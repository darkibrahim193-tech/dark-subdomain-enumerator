#!/usr/bin/env python3
"""
DARK IBRAHIM SUBDOMAIN ENUMERATOR v4.0.4
=========================================
Passive subdomain enumeration via crt.sh certificate
transparency logs. One domain in, every subdomain ever
seen on a public TLS certificate out.

100% passive: no DNS brute-forcing, no port scanning, no
requests to the target itself — only crt.sh is queried.

Real HTTP requests, real crt.sh JSON parsing. No demo data.
Only enumerate domains you own or are authorized to test.

Usage:
    python3 main.py                        # interactive menu
    python3 main.py example.com            # enumerate one domain
    python3 main.py example.com --json     # JSON report to stdout
    python3 main.py example.com --output subs.txt
    python3 main.py example.com --resolve  # DNS-resolve each subdomain
    python3 main.py --file domains.txt     # one domain per line
    python3 main.py --version              # print 4.0.4
"""

__version__ = "4.0.4"
__author__ = "DARK IBRAHIM"

import argparse
import ipaddress
import json
import re
import socket
import sys
import time

import requests
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from pyfiglet import figlet_format

console = Console()

CRTSH_URL = "https://crt.sh/?q=%25.{domain}&output=json"
TIMEOUT = 20
MAX_RETRIES = 2
# A normal browser User-Agent: crt.sh rate-limits bare bots harder.
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

# A small subdomain tree — drawn above the big title.
DOMAIN_TREE = r"""
            example.com
           /     |     \
        www    mail    api
"""


def show_banner():
    """Beautiful ASCII banner: subdomain tree + big slant title."""
    console.print(f"[bold amber]{DOMAIN_TREE}[/bold amber]")
    console.print(f"[bold cyan]{figlet_format('SUBDOMAIN', font='slant')}[/bold cyan]")
    console.print("[bold white]  [ SUBDOMAIN ENUMERATOR ][/bold white]")
    console.print("[cyan]  Passive enumeration via crt.sh — Certificate Transparency[/cyan]")
    console.print(f"[dim]  v{__version__} by DARK IBRAHIM[/dim]\n")


# ---------------------------------------------------------------- validation

_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_TLD_RE = re.compile(r"^[a-z]{2,}$")


def validate_domain(raw):
    """Strict domain check. Returns the normalized domain.

    Rejects schemes, paths, ports, userinfo, spaces, underscores,
    empty input and bare IP addresses.
    """
    if raw is None:
        raise ValueError("Domain must not be empty.")
    domain = raw.strip().lower()
    if not domain:
        raise ValueError("Domain must not be empty.")
    if "://" in domain:
        raise ValueError(
            "Give a bare domain (example.com), not a URL — no scheme like http://."
        )
    if "/" in domain or "?" in domain or "#" in domain:
        raise ValueError("Give a bare domain (example.com) — no path or query.")
    if "@" in domain:
        raise ValueError("Give a bare domain (example.com) — no userinfo.")
    if ":" in domain:
        raise ValueError("Give a bare domain (example.com) — no port.")
    if " " in domain or "\t" in domain:
        raise ValueError("Domain must not contain spaces.")
    if "_" in domain:
        raise ValueError("Domain must not contain underscores.")
    # A trailing dot is a valid FQDN root marker — drop it.
    if domain.endswith("."):
        domain = domain[:-1]
    if not domain:
        raise ValueError("Domain must not be empty.")
    if len(domain) > 253:
        raise ValueError("Domain is too long (max 253 characters).")
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise ValueError(
            "Give a domain name (example.com), not a bare IP address."
        )
    labels = domain.split(".")
    if len(labels) < 2:
        raise ValueError(
            "Give a full domain with a TLD (example.com), not a bare name."
        )
    for label in labels:
        if not _LABEL_RE.match(label):
            raise ValueError(
                f"Invalid domain label {label!r} — use letters, digits "
                "and hyphens only, not starting or ending with a hyphen."
            )
    if not _TLD_RE.match(labels[-1]):
        raise ValueError(
            "Invalid TLD — it must be at least 2 letters (e.g. .com)."
        )
    return domain


# ---------------------------------------------------------------- crt.sh

class CrtShError(Exception):
    """crt.sh could not be reached or returned unusable data."""


def fetch_crtsh(domain, session=None, sleep=time.sleep):
    """Query crt.sh for a domain. Retries 429/5xx with backoff.

    Returns the parsed JSON list. Raises CrtShError on failure.
    """
    url = CRTSH_URL.format(domain=domain)
    http = session or requests
    last_error = None
    for attempt in range(MAX_RETRIES + 1):
        try:
            resp = http.get(
                url,
                headers={"User-Agent": USER_AGENT},
                timeout=TIMEOUT,
            )
        except requests.RequestException as exc:
            last_error = f"Could not reach crt.sh: {exc}"
            break
        if resp.status_code == 200:
            try:
                data = resp.json()
            except ValueError:
                raise CrtShError(
                    "crt.sh returned a response that is not JSON "
                    "(it may be rate-limiting or down). Try again later."
                )
            if not isinstance(data, list):
                raise CrtShError("crt.sh returned unexpected data (not a list).")
            return data
        if resp.status_code in (429, 500, 502, 503, 504) and attempt < MAX_RETRIES:
            last_error = f"crt.sh returned HTTP {resp.status_code}."
            sleep(2 * (attempt + 1))
            continue
        raise CrtShError(
            f"crt.sh returned HTTP {resp.status_code}. "
            "Try again later, or check the domain spelling."
        )
    raise CrtShError(last_error or "Could not reach crt.sh.")


def parse_subdomains(entries, domain):
    """Extract unique subdomains from crt.sh entries.

    Returns (subdomains, wildcard_count, total_certificates).
    Each entry's name_value may hold several names on separate lines;
    leading '*.' is stripped and counted separately; only the target
    domain itself and its real subdomains are kept.
    """
    found = set()
    wildcards = 0
    for entry in entries or []:
        names = entry.get("name_value") or ""
        for raw in names.splitlines():
            name = raw.strip().lower()
            if not name:
                continue
            if name.startswith("*."):
                wildcards += 1
                name = name[2:]
            if not name:
                continue
            if name == domain or name.endswith("." + domain):
                found.add(name)
    return sorted(found), wildcards, len(entries or [])


def resolve_subdomains(subdomains, resolver=None):
    """DNS-resolve each subdomain. Returns {name: ip or None}.

    Failures mark the name unresolved — never raises.
    """
    getaddrinfo = resolver or socket.getaddrinfo
    results = {}
    for name in subdomains:
        try:
            infos = getaddrinfo(name, 443, proto=socket.IPPROTO_TCP)
            results[name] = infos[0][4][0] if infos else None
        except Exception:
            # Resolution must never crash the report — any failure
            # just means "unresolved".
            results[name] = None
    return results


# ---------------------------------------------------------------- reporting

def build_report(domain, subdomains, wildcard_count, total_certs, resolved=None):
    """One report dict shared by the human, JSON and file outputs."""
    return {
        "tool": "DARK IBRAHIM SUBDOMAIN ENUMERATOR",
        "version": __version__,
        "domain": domain,
        "total_certificates": total_certs,
        "unique_subdomains": len(subdomains),
        "wildcard_count": wildcard_count,
        "subdomains": subdomains,
        "resolved": resolved,
    }


def print_report(report, resolve=False):
    """Human-readable rich report."""
    domain = report["domain"]
    subs = report["subdomains"]
    resolved = report.get("resolved") or {}
    if subs:
        verdict = f"[bold green]{len(subs)} subdomains found[/bold green]"
    else:
        verdict = "[yellow]No subdomains found in CT logs[/yellow]"
    console.print(
        Panel(
            f"Domain: [bold white]{domain}[/bold white]\n"
            f"Certificates seen: [bold white]{report['total_certificates']}[/bold white]   "
            f"Unique subdomains: [bold white]{len(subs)}[/bold white]   "
            f"Wildcards: [bold white]{report['wildcard_count']}[/bold white]\n"
            f"{verdict}",
            title="SUBDOMAIN — RESULT",
            border_style="cyan",
        )
    )
    if not subs:
        console.print(
            "[dim]crt.sh has no certificates for this domain (yet). "
            "That is not an error — the domain may simply have no "
            "public TLS certificates, or only very new ones.[/dim]"
        )
        return
    table = Table(show_header=True, header_style="bold cyan")
    table.add_column("#", style="dim", width=4)
    table.add_column("Subdomain", style="white")
    if resolve:
        table.add_column("Resolved", style="green")
        table.add_column("IP", style="dim")
    for i, name in enumerate(subs, 1):
        if resolve:
            ip = resolved.get(name)
            table.add_row(
                str(i), name, "Yes" if ip else "No", ip or "—"
            )
        else:
            table.add_row(str(i), name)
    console.print(table)


def enumerate_domain(domain, resolve=False, session=None, sleep=time.sleep,
                     resolver=None):
    """Full pipeline for one domain. Returns the report dict."""
    entries = fetch_crtsh(domain, session=session, sleep=sleep)
    subs, wildcards, total = parse_subdomains(entries, domain)
    resolved = resolve_subdomains(subs, resolver=resolver) if resolve else None
    return build_report(domain, subs, wildcards, total, resolved)


def save_subdomains(subdomains, path):
    """Write one subdomain per line. Returns the number written."""
    with open(path, "w", encoding="utf-8") as fh:
        for name in subdomains:
            fh.write(name + "\n")
    return len(subdomains)


# ---------------------------------------------------------------- CLI

def build_parser():
    parser = argparse.ArgumentParser(
        prog="main.py",
        description=(
            "DARK IBRAHIM SUBDOMAIN ENUMERATOR v4.0.4 — passive subdomain "
            "enumeration via crt.sh certificate transparency logs."
        ),
    )
    parser.add_argument("domain", nargs="?", help="Domain to enumerate (example.com)")
    parser.add_argument("--json", action="store_true",
                        help="Print the JSON report to stdout")
    parser.add_argument("--output", metavar="FILE",
                        help="Save the subdomain list to a file (one per line)")
    parser.add_argument("--file", metavar="FILE",
                        help="File with one domain per line")
    parser.add_argument("--resolve", action="store_true",
                        help="DNS-resolve each subdomain (slower)")
    parser.add_argument("--version", action="version",
                        version=__version__)
    return parser


def run_one(domain, args, json_mode=False):
    """Enumerate one domain and print/save the result. Returns exit code."""
    try:
        domain = validate_domain(domain)
    except ValueError as exc:
        console.print(f"[bold red]Invalid domain:[/bold red] {exc}")
        return 2
    try:
        report = enumerate_domain(domain, resolve=args.resolve)
    except CrtShError as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        return 1
    if args.output:
        try:
            n = save_subdomains(report["subdomains"], args.output)
        except OSError as exc:
            console.print(f"[bold red]Error:[/bold red] cannot write {args.output}: {exc}")
            return 1
        console.print(f"[green]Saved {n} subdomains to {args.output}[/green]")
    if json_mode or args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report, resolve=args.resolve)
    return 0


def run_file(path, args):
    """Enumerate every domain in a file. Returns exit code."""
    try:
        with open(path, encoding="utf-8") as fh:
            lines = [line.strip() for line in fh if line.strip()]
    except OSError as exc:
        console.print(f"[bold red]Error:[/bold red] cannot read {path}: {exc}")
        return 1
    if not lines:
        console.print("[yellow]The file has no domains in it.[/yellow]")
        return 0
    code = 0
    for raw in lines:
        console.print(f"\n[bold cyan]=== {raw} ===[/bold cyan]")
        rc = run_one(raw, args)
        if rc != 0:
            code = rc
    return code


def show_about():
    console.print(
        Panel(
            f"[bold white]SUBDOMAIN ENUMERATOR v{__version__}[/bold white]\n"
            "Passive subdomain enumeration via crt.sh certificate\n"
            "transparency logs. No DNS brute-forcing, no port scans,\n"
            "no requests to the target itself.\n\n"
            "By [bold cyan]DARK IBRAHIM[/bold cyan] — Cyber Security Expert & Bug Hunter\n"
            "GitHub : https://github.com/darkibrahim193-tech/dark-subdomain-enumerator\n"
            "Website: https://darkibrahim193-tech.github.io/\n"
            "Telegram: https://t.me/Hunter_1B4H14\n\n"
            "[dim]Only enumerate domains you own or are authorized to test.[/dim]",
            title="About",
            border_style="cyan",
        )
    )


def interactive_menu():
    """Rich interactive menu — the prompt is the house style."""
    show_banner()
    while True:
        console.print("[bold cyan]═══ MENU ═══[/bold cyan]")
        console.print("[1] Enumerate subdomains for a domain")
        console.print("[2] Enumerate from a file (one domain per line)")
        console.print("[3] About")
        console.print("[99] Exit")
        choice = console.input(
            "┌─[DARK IBRAHIM@Subdomain]─[~]\n└──╼ $ "
        ).strip()
        if choice == "1":
            raw = console.input("Enter domain to enumerate: ").strip()
            run_one(raw, argparse.Namespace(json=False, output=None, resolve=False))
            console.input("\nPress Enter to continue...")
        elif choice == "2":
            path = console.input("Enter path to domains file: ").strip()
            run_file(path, argparse.Namespace(json=False, output=None, resolve=False))
            console.input("\nPress Enter to continue...")
        elif choice == "3":
            show_about()
            console.input("\nPress Enter to continue...")
        elif choice in ("99", "0", "exit", "quit"):
            console.print("[cyan]Stay safe. WE DEFEND, NOT DESTROY.[/cyan]")
            return 0
        else:
            console.print("[yellow]Invalid choice — pick 1, 2, 3 or 99.[/yellow]")
    return 0


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.domain and args.file:
        parser.error("give either a domain or --file, not both")
    if args.file:
        return run_file(args.file, args)
    if args.domain:
        return run_one(args.domain, args)
    return interactive_menu()


if __name__ == "__main__":
    sys.exit(main())
