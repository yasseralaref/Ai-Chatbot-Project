#!/usr/bin/env python3
"""
ioc_scanner.py - Check IPs / domains from an Excel or CSV file against several
threat-intelligence vendors and write the results to a new Excel file.

Vendors (a vendor is used only if its API key is set):
    VirusTotal  (VT_API_KEY)         IPs + domains
    AbuseIPDB   (ABUSEIPDB_API_KEY)  IPs only
    AlienVault  (OTX_API_KEY)        IPs + domains
    GreyNoise   (GREYNOISE_API_KEY)  IPv4 only (community API, very low quota)
    URLhaus     (URLHAUS_API_KEY)    IPs + domains (abuse.ch Auth-Key)

Usage:
    python ioc_scanner.py input.xlsx                  # every cell of every sheet
    python ioc_scanner.py input.xlsx -s Sheet1 -c IP  # one sheet / one column
    python ioc_scanner.py input.xlsx -o report.xlsx --vendors virustotal abuseipdb
"""
import argparse
import ipaddress
import os
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from urllib.parse import urlsplit

import pandas as pd
import requests
from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

# ========================= EASY CONFIG (edit here) =========================
# Environment variables with the same names take priority.
# NEVER commit or share this file with real keys in it.
API_KEYS = {
    "VT_API_KEY": "",          # VirusTotal
    "ABUSEIPDB_API_KEY": "",   # AbuseIPDB
    "OTX_API_KEY": "",         # AlienVault OTX
    "GREYNOISE_API_KEY": "",   # GreyNoise
    "URLHAUS_API_KEY": "",     # URLhaus (abuse.ch Auth-Key)
}
# Used when you run the script without arguments (e.g. press F5 in VS Code)
INPUT_FILE = "mylist.xlsx"
# ===========================================================================

TIMEOUT = 30
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+([a-z]{2,63}|xn--[a-z0-9-]{2,59})$")
FILE_EXTENSIONS = {"exe", "dll", "txt", "log", "pdf", "docx", "xlsx", "csv", "png", "jpg"}
# higher = worse
RANK = {"error": -1, "unknown": 0, "clean": 1, "suspicious": 2, "malicious": 3}
COLORS = {"malicious": "F4B6B6", "suspicious": "FFE699", "clean": "C6EFCE", "error": "D9D9D9"}


@dataclass
class Result:
    verdict: str
    details: str = ""


# ------------------------------- Input -----------------------------------
def normalize(raw):
    """Clean one token; return (indicator, "ip"|"domain") or (None, None)."""
    if raw is None:
        return None, None
    s = str(raw).strip().lower().strip("\"'<>,;")
    # un-defang: hxxp://evil[.]com, evil(.)com
    s = s.replace("hxxp", "http").replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
    if not s:
        return None, None
    try:
        return str(ipaddress.ip_address(s)), "ip"
    except ValueError:
        pass
    if "@" in s and "://" not in s:  # e-mail address
        return None, None
    try:
        host = (urlsplit(s if "://" in s else "//" + s).hostname or "").rstrip(".")
    except ValueError:
        return None, None
    try:
        return str(ipaddress.ip_address(host)), "ip"
    except ValueError:
        pass
    if DOMAIN_RE.match(host) and host.rsplit(".", 1)[1] not in FILE_EXTENSIONS:
        return host, "domain"
    return None, None


def read_indicators(path, sheet=None, column=None):
    """Return unique [(indicator, type)] in order of first appearance."""
    if path.lower().endswith(".csv"):
        sheets = {"csv": pd.read_csv(path, header=None, dtype=str)}
    else:
        sheets = pd.read_excel(path, sheet_name=sheet, header=None, dtype=str)
        if sheet is not None:
            sheets = {sheet: sheets}

    found = {}
    column_seen = False
    for frame in sheets.values():
        if frame.empty:
            continue
        if column:
            header = frame.iloc[0].fillna("").str.strip().str.lower()
            matches = [i for i, name in enumerate(header) if name == column.lower()]
            if not matches:
                continue
            column_seen = True
            frame = frame.iloc[1:, matches]
        for cell in frame.to_numpy().flatten():
            if not isinstance(cell, str):
                continue
            for token in re.split(r"[\s,;|]+", cell):
                indicator, kind = normalize(token)
                if indicator:
                    found[indicator] = kind
    if column and not column_seen:
        raise ValueError(f"Column '{column}' not found")
    return list(found.items())


# ------------------------------- Vendors ---------------------------------
class Vendor:
    name = ""
    env = ""
    interval = 1.0  # minimum seconds between requests

    def __init__(self, key):
        self.key = key
        self.session = requests.Session()
        self.lock = threading.Lock()
        self.last = 0.0
        self.disabled = ""

    def supports(self, indicator, kind):
        return True

    def request(self, method, url, **kwargs):
        """Rate-limited request with retries. Returns None on 404."""
        with self.lock:
            if self.disabled:
                raise RuntimeError(self.disabled)
            for attempt in range(3):
                time.sleep(max(0, self.last + self.interval - time.monotonic()))
                try:
                    r = self.session.request(method, url, timeout=TIMEOUT, **kwargs)
                except requests.RequestException as e:
                    if attempt == 2:
                        raise RuntimeError(type(e).__name__) from e
                    continue
                finally:
                    self.last = time.monotonic()
                if r.status_code in (401, 403):
                    self.disabled = f"API key rejected (HTTP {r.status_code})"
                    raise RuntimeError(self.disabled)
                if r.status_code == 429:
                    if attempt == 2:
                        self.disabled = "Rate limit / quota exhausted"
                        raise RuntimeError(self.disabled)
                    time.sleep(60)
                    continue
                if r.status_code == 404:
                    return None
                if r.status_code >= 500 and attempt < 2:
                    continue
                if not r.ok:
                    raise RuntimeError(f"HTTP {r.status_code}")
                return r.json()

    def check(self, indicator, kind):
        raise NotImplementedError


class VirusTotal(Vendor):
    name, env, interval = "virustotal", "VT_API_KEY", 15.5  # free tier: 4/min

    def check(self, indicator, kind):
        path = "ip_addresses" if kind == "ip" else "domains"
        data = self.request("GET", f"https://www.virustotal.com/api/v3/{path}/{indicator}",
                            headers={"x-apikey": self.key})
        if data is None:
            return Result("unknown", "not found")
        stats = data["data"]["attributes"].get("last_analysis_stats", {})
        bad, sus = stats.get("malicious", 0), stats.get("suspicious", 0)
        if bad >= 3:
            verdict = "malicious"
        elif bad or sus:
            verdict = "suspicious"
        else:
            verdict = "clean" if stats.get("harmless", 0) else "unknown"
        return Result(verdict, f"{bad} malicious, {sus} suspicious engines")


class AbuseIPDB(Vendor):
    name, env = "abuseipdb", "ABUSEIPDB_API_KEY"

    def supports(self, indicator, kind):
        return kind == "ip"

    def check(self, indicator, kind):
        data = self.request("GET", "https://api.abuseipdb.com/api/v2/check",
                            headers={"Key": self.key, "Accept": "application/json"},
                            params={"ipAddress": indicator, "maxAgeInDays": 90})
        if data is None:
            return Result("unknown", "not found")
        d = data["data"]
        score, reports = d.get("abuseConfidenceScore", 0), d.get("totalReports", 0)
        verdict = "malicious" if score >= 75 else "suspicious" if score >= 25 else "clean"
        return Result(verdict, f"score {score}%, {reports} reports")


class OTX(Vendor):
    name, env = "alienvault", "OTX_API_KEY"

    def check(self, indicator, kind):
        section = "domain" if kind == "domain" else f"IPv{ipaddress.ip_address(indicator).version}"
        data = self.request("GET", f"https://otx.alienvault.com/api/v1/indicators/{section}/{indicator}/general",
                            headers={"X-OTX-API-KEY": self.key})
        if data is None:
            return Result("unknown", "not found")
        pulses = data.get("pulse_info", {}).get("count", 0)
        # a pulse is a community mention, not proof, so never "malicious" on its own
        return Result("suspicious" if pulses else "unknown", f"{pulses} pulses")


class GreyNoise(Vendor):
    name, env, interval = "greynoise", "GREYNOISE_API_KEY", 2.0

    def supports(self, indicator, kind):
        return kind == "ip" and ipaddress.ip_address(indicator).version == 4

    def check(self, indicator, kind):
        data = self.request("GET", f"https://api.greynoise.io/v3/community/{indicator}",
                            headers={"key": self.key})
        if data is None:
            return Result("unknown", "not observed")
        cls = data.get("classification", "unknown")
        if cls == "malicious":
            verdict = "malicious"
        elif data.get("riot") or cls == "benign":
            verdict = "clean"
        else:
            verdict = "suspicious" if data.get("noise") else "unknown"
        return Result(verdict, f"{cls} {data.get('name', '')}".strip())


class URLhaus(Vendor):
    name, env = "urlhaus", "URLHAUS_API_KEY"

    def check(self, indicator, kind):
        data = self.request("POST", "https://urlhaus-api.abuse.ch/v1/host/",
                            headers={"Auth-Key": self.key}, data={"host": indicator})
        status = (data or {}).get("query_status")
        if status == "no_results":
            return Result("unknown", "not listed")
        if status != "ok":
            raise RuntimeError(f"query failed: {status}")
        urls = data.get("urls", [])
        online = sum(u.get("url_status") == "online" for u in urls)
        verdict = "malicious" if online else "suspicious" if urls else "unknown"
        return Result(verdict, f"{len(urls)} URLs, {online} online")


VENDORS = [VirusTotal, AbuseIPDB, OTX, GreyNoise, URLhaus]


# ------------------------------ Scan + report ----------------------------
def safe_check(vendor, indicator, kind):
    """One failing lookup must never stop the whole scan."""
    if not vendor.supports(indicator, kind):
        return None
    try:
        return vendor.check(indicator, kind)
    except Exception as e:
        return Result("error", str(e)[:200])


def overall(results):
    """Worst verdict wins. 'clean' is downgraded if any lookup failed."""
    verdicts = [r.verdict for r in results if r]
    if not verdicts:
        return "unknown"
    worst = max(verdicts, key=RANK.get)
    if worst in ("clean", "unknown") and "error" in verdicts:
        return "error"
    return worst


def scan(indicators, vendors):
    rows = []
    # one worker per vendor: vendors run in parallel, each within its own rate limit
    with ThreadPoolExecutor(max_workers=len(vendors)) as pool:
        for n, (indicator, kind) in enumerate(indicators, 1):
            if kind == "ip" and not ipaddress.ip_address(indicator).is_global:
                rows.append((indicator, kind, "skipped", {}))  # never sent to vendors
            else:
                futures = {v.name: pool.submit(safe_check, v, indicator, kind) for v in vendors}
                results = {name: f.result() for name, f in futures.items()}
                rows.append((indicator, kind, overall(results.values()), results))
            print(f"[{n}/{len(indicators)}] {indicator}: {rows[-1][2]}", flush=True)
    return rows


def write_report(rows, vendors, path):
    wb = Workbook()
    ws = wb.active
    ws.title = "Results"
    ws.append(["Indicator", "Type", "Verdict"] + [v.name for v in vendors])
    for indicator, kind, verdict, results in rows:
        cells = [f"{r.verdict}: {r.details}" if (r := results.get(v.name)) else "n/a" for v in vendors]
        ws.append([indicator, kind, verdict] + cells)
        for cell in ws[ws.max_row][2:]:
            color = COLORS.get(str(cell.value).split(":")[0])
            if color:
                cell.fill = PatternFill("solid", fgColor=color)
    for cell in ws[1]:
        cell.font = Font(bold=True)
        cell.alignment = Alignment(horizontal="center")
    for i in range(1, ws.max_column + 1):
        ws.column_dimensions[get_column_letter(i)].width = 40 if i != 2 and i != 3 else 12
    ws.freeze_panes = "B2"
    ws.auto_filter.ref = ws.dimensions
    wb.save(path)


def main(argv=None):
    p = argparse.ArgumentParser(description="Check IPs/domains against threat-intel vendors.")
    p.add_argument("input", nargs="?", default=INPUT_FILE, help=".xlsx or .csv file")
    p.add_argument("-s", "--sheet", help="only this sheet")
    p.add_argument("-c", "--column", help="only this column (header in first row)")
    p.add_argument("-o", "--output", default="report.xlsx")
    p.add_argument("--vendors", nargs="+", choices=[v.name for v in VENDORS])
    args = p.parse_args(argv)

    if os.path.abspath(args.input) == os.path.abspath(args.output):
        sys.exit("Output file must be different from the input file.")
    chosen = [v for v in VENDORS if not args.vendors or v.name in args.vendors]
    keys = {v: os.environ.get(v.env) or API_KEYS[v.env] for v in chosen}
    vendors = [v(key) for v, key in keys.items() if key]
    if not vendors:
        sys.exit("No API keys found. Set one of: " + ", ".join(v.env for v in chosen))
    try:
        indicators = read_indicators(args.input, args.sheet, args.column)
    except (OSError, ValueError) as e:
        sys.exit(f"Could not read input: {e}")
    if not indicators:
        sys.exit("No IPs or domains found.")

    print(f"{len(indicators)} indicators, vendors: {', '.join(v.name for v in vendors)}")
    write_report(scan(indicators, vendors), vendors, args.output)
    print(f"Saved {args.output}")


if __name__ == "__main__":
    main()
