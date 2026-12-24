#!/usr/bin/env python3
"""
ioc_scanner.py - Check IPs / domains from an Excel sheet against several
threat-intelligence vendors and write the results to a new Excel file.

Vendors (a vendor is used only if its API key is set):
    VirusTotal   (VT_API_KEY)          IPs + domains
    AbuseIPDB    (ABUSEIPDB_API_KEY)   IPs only
    AlienVault   (OTX_API_KEY)         IPs + domains
    GreyNoise    (GREYNOISE_API_KEY)   IPs only   (community API)
    URLhaus      (URLHAUS_API_KEY)     IPs + domains (abuse.ch Auth-Key)

Usage:
    pip install requests pandas openpyxl
    python ioc_scanner.py input.xlsx                    # scans every cell of every sheet
    python ioc_scanner.py input.xlsx -s Sheet1 -c IP    # one sheet / one column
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
from urllib.parse import urlparse

import pandas as pd
import requests
from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

# ========================= EASY CONFIG (edit here) =========================
# Paste your API keys between the quotes. Leave "" for vendors you don't use.
# (Environment variables with the same names also work and take priority.)
API_KEYS = {
    "VT_API_KEY": "",          # VirusTotal
    "ABUSEIPDB_API_KEY": "",   # AbuseIPDB
    "OTX_API_KEY": "",         # AlienVault OTX
    "GREYNOISE_API_KEY": "",   # GreyNoise
    "URLHAUS_API_KEY": "",     # URLhaus (abuse.ch Auth-Key)
}
# Excel file used when you run the script without arguments (e.g. press F5 in VS Code)
INPUT_FILE = "mylist.xlsx"
# ===========================================================================

TIMEOUT = 30
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

# status ranking: higher = worse
RANK = {"error": -1, "skipped": -1, "unknown": 0, "clean": 1, "suspicious": 2, "malicious": 3}


# --------------------------------------------------------------------------
# Input handling
# --------------------------------------------------------------------------
def normalize(raw):
    """Clean a cell value; return (indicator, type) or (None, None)."""
    if raw is None:
        return None, None
    s = str(raw).strip().lower()
    if not s or s == "nan":
        return None, None
    # un-defang: hxxp://evil[.]com, evil(.)com
    s = s.replace("hxxp", "http").replace("[.]",