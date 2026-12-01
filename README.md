<div align="center">

<img src="logo.jpg" alt="DARK IBRAHIM Logo" width="400">

# SUBDOMAIN ENUMERATOR v4.0.4

```
            example.com
           /     |     \
        www    mail    api
   _____ __  ______  ____  ____  __  ______    _____   __
  / ___// / / / __ )/ __ \/ __ \/  |/  /   |  /  _/ | / /
  \__ \/ / / / __  / / / / / / / /|_/ / /| |  / //  |/ /
 ___/ / /_/ / /_/ / /_/ / /_/ / /  / / ___ |_/ // /|  /
/____/\____/_____/_____/\____/_/  /_/_/  |_/___/_/ |_/
```

**Cyber Security Expert & Bug Hunter**

![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Version](https://img.shields.io/badge/version-4.0.4-orange)
![Role](https://img.shields.io/badge/Cyber%20Security%20Expert%20%26%20Bug%20Hunter-red)
[![GitHub](https://img.shields.io/badge/GitHub-darkibrahim193--tech-black?logo=github)](https://github.com/darkibrahim193-tech)
[![Website](https://img.shields.io/badge/Website-darkibrahim193--tech.github.io-blue)](https://darkibrahim193-tech.github.io/)
[![Telegram](https://img.shields.io/badge/Telegram-%40Hunter__1B4H14-blue?logo=telegram)](https://t.me/Hunter_1B4H14)

```
Developer : DARK IBRAHIM
Title     : Cyber Security Expert & Bug Hunter
GitHub    : https://github.com/darkibrahim193-tech/dark-subdomain-enumerator
Website   : https://darkibrahim193-tech.github.io/
Telegram  : https://t.me/Hunter_1B4H14
```

</div>

**SUBDOMAIN ENUMERATOR** is a passive subdomain enumeration tool for security researchers and bug hunters:
one command queries the crt.sh certificate transparency logs and lists every subdomain of a domain
that ever appeared on a public TLS certificate. It is **100% passive** — no DNS brute-forcing, no port
scanning, no requests to the target itself. Only crt.sh is contacted.

## Features

| Area | What it does |
|------|--------------|
| Source | crt.sh certificate transparency logs (`https://crt.sh/?q=%25.<domain>&output=json`) |
| Parsing | Multi-line `name_value` fields, duplicate removal, wildcard (`*.`) handling, case-insensitive |
| Filtering | Only the target domain and its real subdomains are kept — look-alikes like `notexample.com` are dropped |
| Wildcards | Wildcard certificates are counted separately and their base names listed |
| Resolve | Optional `--resolve` DNS-resolves every subdomain and marks it resolved/unresolved with its IP |
| Output | Colour console report, JSON report, plain subdomain list file |
| Resilience | Retries HTTP 429/5xx with backoff, 20s timeout, TLS verification ON |
| Validation | Strict domain check — rejects URLs, IPs, ports, paths and bad labels |
| Exit codes | `0` success — `1` request/file failure — `2` invalid input |

## Installation

```bash
git clone https://github.com/darkibrahim193-tech/dark-subdomain-enumerator.git
cd dark-subdomain-enumerator
pip install -r requirements.txt
```

Requires Python 3.9 or newer. Works on Linux (Kali Linux, Kali NetHunter, Arch Linux), macOS and Windows.

## Usage

```bash
# Interactive menu
python3 main.py

# Enumerate one domain
python3 main.py example.com

# JSON report to stdout
python3 main.py example.com --json

# Save the subdomain list to a file (one per line)
python3 main.py example.com --output subs.txt

# Also DNS-resolve every subdomain found
python3 main.py example.com --resolve

# Several domains from a file (one per line)
python3 main.py --file domains.txt

# Combine: JSON + resolve + save
python3 main.py example.com --json --resolve --output subs.txt
```

| Option | Description |
|--------|-------------|
| `DOMAIN` | Domain to enumerate (example.com) |
| `--json` | Print the JSON report to stdout |
| `--output FILE` | Save the subdomain list to a file (one per line) |
| `--file FILE` | File with one domain per line |
| `--resolve` | DNS-resolve each subdomain (slower) |
| `--version` | Print the version (4.0.4) |
| `--help` | Show all options |

### Sample output

```text
╭────────────── SUBDOMAIN — RESULT ───────────────╮
│ Domain: example.com                             │
│ Certificates seen: 12   Unique subdomains: 6   │
│ Wildcards: 2                                    │
│ 6 subdomains found                              │
╰─────────────────────────────────────────────────╯
┏━━━━┳━━━━━━━━━━━━━━━━━━━━━━┓
┃ #  ┃ Subdomain            ┃
┡━━━━╇━━━━━━━━━━━━━━━━━━━━━━┩
│ 1  │ api.example.com      │
│ 2  │ deep.sub.example.com │
│ 3  │ example.com          │
│ 4  │ mail.example.com     │
│ 5  │ smtp.example.com     │
│ 6  │ www.example.com      │
└────┴──────────────────────┘
```

```json
{
  "tool": "DARK IBRAHIM SUBDOMAIN ENUMERATOR",
  "version": "4.0.4",
  "domain": "example.com",
  "total_certificates": 12,
  "unique_subdomains": 6,
  "wildcard_count": 2,
  "subdomains": [
    "api.example.com",
    "deep.sub.example.com",
    "example.com",
    "mail.example.com",
    "smtp.example.com",
    "www.example.com"
  ],
  "resolved": null
}
```

## How it works

1. The tool asks crt.sh for every certificate whose name contains the target domain.
2. Every `name_value` field is split into individual names, lowercased and deduplicated.
3. Wildcard entries (`*.api.example.com`) are counted and their base name (`api.example.com`) is kept.
4. Names that are not the target domain or one of its subdomains are discarded.
5. With `--resolve`, each subdomain is DNS-resolved and marked resolved/unresolved.

Because certificate transparency logs are public and permanent, subdomains found here may be
old, retired or internal names that were once on a public certificate — verify anything
important with a live DNS lookup (`--resolve`) before using it.

## Limitations

- Only subdomains that appeared on a **public TLS certificate** are found. A subdomain
  with no certificate (or only a private/internal one) will not appear.
- crt.sh can be slow or rate-limited at busy times — the tool retries HTTP 429/5xx
  automatically, but a very large domain may still take a while.
- Results depend on crt.sh being reachable; the tool cannot work offline.

## License and disclaimer

Released under the [MIT License](LICENSE).

**Only enumerate domains that you own or are explicitly authorised to test.** This tool is
strictly for educational purposes and authorized penetration testing only. DARK IBRAHIM is
not responsible for any misuse.

---

<div align="center">

Made by **DARK IBRAHIM** - Cyber Security Expert & Bug Hunter - [GitHub](https://github.com/darkibrahim193-tech/dark-subdomain-enumerator) - [Website](https://darkibrahim193-tech.github.io/) - [Telegram](https://t.me/Hunter_1B4H14)

</div>
