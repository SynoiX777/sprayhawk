<p align="center">
  <img src="assets/logo.jpg" alt="SprayHawk logo" width="640">
</p>

# 🦅 SprayHawk — Active Directory Multi-Mode Attack Engine

[🇦🇿 Azərbaycanca](README.az.md) | [🇹🇷 Türkçe](README.tr.md)

A multi-mode Active Directory attack toolkit: Password Spray, classic Brute Force, and Hydra integration, with a live terminal UI.

[![CI](https://github.com/SynoiX777/sprayhawk/actions/workflows/ci.yml/badge.svg)](https://github.com/SynoiX777/sprayhawk/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10+-blue.svg)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

## ⚠️ Legal Use Notice

This tool is intended **ONLY** for:
- Authorized penetration testing engagements (written permission required)
- CTF / lab environments (HackTheBox, TryHackMe, etc.)
- Your own lab / test network

Using this against systems without authorization is **illegal**. The author assumes no liability for misuse.

## ✨ Features

- 🎯 **3 attack modes:**
  - `--ps` Password Spray — many users, 1-2 passwords (lockout-safe)
  - `--bf` Classic Brute Force — 1 user, full wordlist, automatic lockout protection
  - `--hbf` Hydra Brute Force — wraps the system `hydra` binary, wide protocol support
- 🔀 **Two protocols** — SMB (445) and LDAP
- 🌍 **Multilingual interface** — English / Azerbaijani / Turkish (`--lang en|az|tr`)
- 📊 **Live terminal UI** — real-time stats, progress bar, findings panel (`rich` library)
- 🔒 **Smart status detection** — distinguishes "wrong password" from "account locked/disabled"
- 📡 **Live ping/latency indicator** — color-coded ping to the DC, refreshed during the attack
- 🧭 **Detection Probability Index** — a 0-100% heuristic gauge (based on delay/jitter/speed/error rate) that estimates how "loud" the current attack pattern is. This is a visual/educational indicator only — it has no real WAF/SIEM integration
- ⚡ **Glitch banner intro** — a short cyberpunk-style flicker animation on startup (disable with `--no-glitch`)
- 🕸️ **Dark-themed HTML Cyber Report** — export a styled, card-based HTML report of the attack (`--html-report report.html`) in addition to CSV/JSON
- 👥 **Multi-user Brute Force (`-MU`)** — runs the full password list against every user in a list, tracking lockout per-user and skipping to the next instead of stopping entirely (HIGH risk — always pair with `--lockout-threshold`)
- 🛡️ **AD Lockout Policy Check (`--check-policy`)** — queries the DC's lockout policy (via `crackmapexec`/`rpcclient`) before attacking, informational only, never blocks the attack
- 📤 **Result export** — CSV and JSON formats

## 📦 Installation

```bash
git clone https://github.com/SynoiX777/sprayhawk.git
cd sprayhawk
python3 -m venv .venv && source .venv/bin/activate
pip install .
```

For Hydra mode, also install:
```bash
sudo apt install hydra
```

## 🚀 Usage

```bash
# Password Spray (SMB)
python3 sprayhawk.py --ps --smb -d corp.local -U users.txt -p "Summer2026!" --dc 10.10.10.10

# Classic Brute Force (1 user, protected by lockout threshold)
python3 sprayhawk.py --bf --smb -d corp.local -u admin -P rockyou.txt --dc 10.10.10.10 --lockout-threshold 5

# Hydra Brute Force
python3 sprayhawk.py --hbf -d corp.local -U users.txt -P passwords.txt --dc 10.10.10.10 --service smb

# With Azerbaijani interface, HTML report, and no glitch intro
python3 sprayhawk.py --ps --smb -d corp.local -U users.txt -p "Summer2026!" --dc 10.10.10.10 \
  --lang az --html-report report.html --no-glitch

# Multi-user brute force with policy check first
python3 sprayhawk.py --bf --smb -d corp.local -MU users.txt -P passwords.txt --dc 10.10.10.10 \
  --lockout-threshold 5 --check-policy
```

## 🔧 Parameters

| Parameter | Description |
|---|---|
| `--ps` / `--bf` / `--hbf` | Attack mode selection |
| `-d, --domain` | Domain name |
| `--dc` | Domain Controller IP address |
| `-U, --userlist` | Username list file |
| `-u, --username` | Single target user (for --bf) |
| `-MU, --multiuser` | Multi-user brute force: full password list against every user in this file (HIGH risk) |
| `-P, --passwordlist` | Password list file |
| `-p, --password` | Single password |
| `--smb` / `--ldap` | Protocol selection |
| `--delay` / `--jitter` | Delay between attempts |
| `--lockout-threshold` | AD lockout threshold (for --bf) |
| `-o, --output` | Export results (.csv/.json) |
| `--html-report` | Export a dark-themed Cyber HTML report |
| `--lang` | Interface language: `en`, `az`, `tr` (default: `en`) |
| `--no-glitch` | Disable the glitch banner intro animation |
| `--check-policy` | Query the DC's lockout policy before attacking (informational only) |

## 🧠 Why is Password Spray different from Brute Force?

Password spraying uses **many users + few passwords** — each account gets only 1-2 attempts, minimizing lockout risk. Brute-force instead tries many passwords against a single account, usually triggering a lockout quickly.

## 🆕 Advanced options

**Pass-the-Hash** — spray an NTLM hash instead of a password (SMB, `--ps`):

```bash
sprayhawk --ps -d LAB.LOCAL --dc 10.10.10.10 -U users.txt \
    -H 31d6cfe0d16ae931b73c59d7e0c089c0 --smb
# or LM:NT
sprayhawk --ps ... -H aad3b435b51404eeaad3b435b51404ee:31d6...c0 --smb
```

**Lockout-aware auto-pacing** — let SprayHawk compute a safe wait between rounds
from the domain's lockout policy, so attempts stay under the threshold:

```bash
sprayhawk --ps -d LAB.LOCAL --dc 10.10.10.10 -U users.txt -P passes.txt --smb \
    --auto-pace --lockout-threshold 5 --observation-window 30
```

**Resume / state file** — save progress and skip already-tried combinations when
a long spray is interrupted:

```bash
sprayhawk --ps ... --state run1.json      # re-run the same command to resume
```

**Kerberos username enumeration** — find valid usernames with no passwords and
no lockout risk (also flags AS-REP-roastable accounts):

```bash
sprayhawk --user-enum -d LAB.LOCAL --dc 10.10.10.10 -U users.txt
```

## 📄 License

MIT License
