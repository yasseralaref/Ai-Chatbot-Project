# IOC Scanner

Checks IPs and domains from an Excel/CSV file against VirusTotal, AbuseIPDB,
AlienVault OTX, GreyNoise and URLhaus, then writes a colour-coded Excel report.

## Setup
    pip install -r requirements.txt

Set at least one key: `VT_API_KEY`, `ABUSEIPDB_API_KEY`, `OTX_API_KEY`,
`GREYNOISE_API_KEY`, `URLHAUS_API_KEY`.

    export VT_API_KEY="your-key"       # Linux / macOS
    $env:VT_API_KEY="your-key"         # Windows PowerShell

## Usage
    python ioc_scanner.py input.xlsx
    python ioc_scanner.py input.xlsx -c IP -o report.xlsx

## Notes
- Private and reserved IPs are never sent to vendors.
- Indicators you scan are shared with third parties. Check your company's policy first.
- Free API tiers are limited. VirusTotal allows about 4 lookups per minute.
- "unknown" does not mean safe. Verdict thresholds are a starting point; tune them.
