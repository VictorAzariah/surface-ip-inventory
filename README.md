# surface-ip-inventory

[![CI](https://github.com/VictorAzariah/surface-ip-inventory/actions/workflows/ci.yml/badge.svg)](https://github.com/VictorAzariah/surface-ip-inventory/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/VictorAzariah/surface-ip-inventory)](https://github.com/VictorAzariah/surface-ip-inventory/releases)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Providers](https://img.shields.io/badge/APIs-Shodan%20%7C%20FOFA%20%7C%20Censys%20%7C%20ZoomEye-orange.svg)](#3-supported-providers)

A modular Python CLI tool for collecting, validating, deduplicating, and scope-filtering IPv4 and IPv6 addresses from official internet asset-search APIs (**Shodan**, **FOFA**, **Censys**, and **ZoomEye**) for **authorized external attack-surface discovery and asset inventory**.

Inspired by Shodan's Facet Analysis view (`ip` facet counts ranked alongside total matching results), `surface-ip-inventory` unifies multi-provider IP collection into one repeatable terminal workflow with strict scope enforcement, built-in Shodan & FOFA query catalogs, and clean, automation-ready output files.

```text
  ====================================================================
     ____              __                  ___ ____
    / ___| _   _ _ __ / _| __ _  ___ ___  |_ _|  _ \
    \___ \| | | | '__| |_ / _` |/ __/ _ \  | || |_) |
     ___) | |_| | |  |  _| (_| | (_|  __/  | ||  __/
    |____/ \__,_|_|  |_|  \__,_|\___\___| |___|_|    I N V E N T O R Y

      [>] External Attack-Surface OSINT Collector  |  v1.6.0
      [*] Shodan * FOFA * Censys * ZoomEye * URLScan * crt.sh * +Free
  ====================================================================
```
*(In interactive terminals, the banner renders with a cyan -> blue -> magenta ANSI gradient and neon accents; respects `NO_COLOR`, non-TTY pipes, and `--no-banner`.)*

> **Authorization Notice:** Always ensure your queries and usage comply with your authorization and each provider's Terms of Service. `--scope scope.json` is **optional** — pass it whenever you want to filter results down to specific CIDRs, ASNs, or domains. Explicit confirmation (`YES` interactively or `--authorized` in non-interactive shells) is still required before running `collect`.

## Quick Start

```bash
git clone https://github.com/VictorAzariah/surface-ip-inventory.git
cd surface-ip-inventory
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env && cp scope.json.example scope.json

python main.py providers                 # Check configured API keys (never prints secrets)
python main.py queries --shodan          # Browse Shodan filters & inventory queries
python main.py queries --fofa            # Browse FOFA operators, fields & queries
python main.py collect --provider shodan --query 'http.html:"WordPress"' --scope scope.json
```

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [Features](#2-features)
3. [Supported Providers](#3-supported-providers)
4. [Prerequisites](#4-prerequisites)
5. [Installation (Windows & Kali Linux)](#5-installation)
6. [API Key Configuration](#6-api-key-configuration)
7. [Scope Configuration & Authorization](#7-scope-configuration--authorization)
8. [Usage Examples](#8-usage-examples)
9. [Output Files](#9-output-files)
10. [Troubleshooting](#10-troubleshooting)
11. [Official API Documentation Links](#11-official-api-documentation-links)
12. [Responsible-Use Disclaimer](#12-responsible-use-disclaimer)

---

## 1. Project Overview

Security teams and defenders often need a consolidated inventory of exposed IP addresses belonging to their authorized attack surface across multiple asset-search engines. Each platform uses its own query syntax, authentication scheme, pagination model, and response format.

`surface-ip-inventory` abstracts each platform behind a clean adapter interface (`surface_ip_inventory/providers/`), collects available pages using official documented APIs only, validates every IPv4/IPv6 address with Python's `ipaddress` module, filters results against your mandatory `scope.json`, removes duplicates across pages and providers, and exports a clean `results/ips.txt` alongside supporting CSV, JSON, and error log files.

It performs **no active scanning, no exploitation, no vulnerability probing, no HTML scraping, and no browser-cookie automation**.

---

## 2. Features

- **Multi-provider adapter architecture**: Shodan, FOFA, Censys (Platform v3 & legacy Search v2), and ZoomEye v2 out of the box.
- **Provider-specific query syntax**: Supply distinct queries per provider via CLI flags, JSON query files, or environment variables.
- **Optional scope filtering (`--scope`):** Filter returned IPs against `scope.json` (CIDRs, ASNs, domains) when assessing specific assets, or omit `--scope` to collect all valid IPs returned by your query (with authorization confirmation still enforced). Rejects unrestricted ranges (`0.0.0.0/0`, `::/0`, IPv4 `< /8`, IPv6 `< /16`) and wildcard-only domains whenever `scope.json` is provided.
- **ASCII art CLI banner:** Pure-ASCII terminal banner compatible with Windows PowerShell and Linux terminals (hide anytime with `--no-banner`; automatically omitted from JSON and `ips.txt` outputs).
- **Explicit authorization gate**: Prompts for interactive `YES` confirmation (or requires `--authorized` in non-interactive shells) before querying any API.
- **Official facet/count collection**: Queries Shodan's `/shodan/host/count` (`facets=ip`) to collect official per-IP matching counts without inventing counts when an API does not provide them.
- **Strict IP validation & normalization**: Extracts IPv4 and IPv6 addresses, normalizes compressed IPv6 notation and unwraps IPv4-mapped IPv6 (`::ffff:x.x.x.x`), rejects malformed values, and sorts numerically (IPv4 before IPv6).
- **Duplicate-free storage**: Collapses duplicates across pages, across providers, and across repeat runs (with `--append`), writing `results/ips.txt` atomically with strictly unique lines.
- **Built-in Shodan & FOFA query catalogs**: Separate CLI options (`queries --shodan`, `queries --fofa`, `queries --all`) with category, keyword, and JSON filtering.
- **Reliability & safety**:
  - Configurable HTTP timeouts and retry with exponential backoff (respecting `Retry-After` on HTTP 429/5xx).
  - Provider isolation so one failing provider does not stop others.
  - Graceful `Ctrl+C` handling that saves partial in-scope results.
  - Automatic secret redaction in error logs, and `httpx`/`httpcore` URL logging suppressed so API keys never leak under `--verbose`.
- **Clean outputs**: Strict IP-only `results/ips.txt`, plus `results/summary.csv`, `results/summary.json`, and `results/errors.log`.

---

## 3. Supported Providers

| Provider | CLI Name | Auth Environment Variables | Official API Endpoints Used | Per-IP Facet Counts |
| :--- | :--- | :--- | :--- | :--- |
| **Shodan** | `shodan` | `SHODAN_API_KEY` | `GET /shodan/host/count`, `GET /shodan/host/search` | Yes (`facets=ip`) |
| **FOFA** | `fofa` | `FOFA_KEY` (`FOFA_EMAIL` optional) | `GET /api/v1/search/all` | No (`N/A`) |
| **Censys** | `censys` | `CENSYS_API_ID` + `CENSYS_API_SECRET` (legacy v2) **or** `CENSYS_API_TOKEN` (+ optional `CENSYS_ORG_ID`, Platform v3) | `GET /api/v2/hosts/search` or `POST /v3/global/search/query` | No (`N/A`) |
| **ZoomEye** | `zoomeye` | `ZOOMEYE_API_KEY` | `POST /v2/search` | No (`N/A`) |
| **URLScan.io (Free)** | `urlscan` | None required (`URLSCAN_API_KEY` optional) | `GET /api/v1/search/` | No (`N/A`) |
| **HackerTarget (Free)** | `hackertarget` | None required | `GET /hostsearch/?q=<domain>` | No (`N/A`) |
| **crt.sh CT Logs (Free)** | `crtsh` | None required | `GET https://crt.sh/?q=%.<domain>&output=json` (+ OS DNS) | No (`N/A`) |
| **Cert Spotter (Free)** | `certspotter` | None required | `GET /v1/issuances?domain=<domain>` (+ OS DNS) | No (`N/A`) |
| **SearXNG Dork API (Custom)** | `searxng` | `SEARXNG_URL` / `--searxng-url` (no key) | `GET <url>/search?format=json` (+ OS DNS) | No (`N/A`) |

> **No API Keys? Free Mode Fans Out Across All Eligible Public Sources:**
> - **Domain queries** (e.g. `example.com`) automatically collect from **URLScan.io + HackerTarget + crt.sh + Cert Spotter** (plus your **SearXNG** instance if `--searxng-url` is set) and deduplicate every IP into `results/ips.txt`. Pass `--no-resolve-dns` to disable OS DNS resolution of CT hostnames.
> - **Keyword queries** (e.g. `php`) query **URLScan.io** (plus **SearXNG** if configured) and print ready-to-use **Google Dork** suggestions for manual browser search (automated Google scraping and CAPTCHA bypassing are intentionally never performed).
> - Generate Google Dorks anytime with `surface-ip-inventory queries --dorks php` or `surface-ip-inventory queries --dorks example.com`.

> **Note on Censys:** Censys is transitioning legacy Search v2 (`CENSYS_API_ID`/`CENSYS_API_SECRET`) to Platform API v3 (`CENSYS_API_TOKEN` Bearer PAT). This tool supports both automatically and prefers Platform v3 if `CENSYS_API_TOKEN` is set.

---

## 4. Prerequisites

- **Python 3.11 or newer**
- `pip` and `venv`
- API credentials for at least one supported provider
- An authorized `scope.json` file covering only assets you own or have permission to assess

---

## 5. Installation

`surface-ip-inventory` supports **two installation & usage methods** — choose whichever fits your workflow.

### Method 1: Run from Source (`requirements.txt` + `python main.py`)

**Windows (PowerShell):**

```powershell
git clone https://github.com/VictorAzariah/surface-ip-inventory.git
cd surface-ip-inventory
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python main.py providers
```

**Kali Linux / Debian / Ubuntu:**

```bash
git clone https://github.com/VictorAzariah/surface-ip-inventory.git
cd surface-ip-inventory
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python main.py providers
```

### Method 2: Package Install (`setup.py` / `pip install`) — Run from Anywhere

Install `surface-ip-inventory` as a Python package and console command via `setup.py` / `pyproject.toml`:

**From a local clone (standard or editable):**

```bash
git clone https://github.com/VictorAzariah/surface-ip-inventory.git
cd surface-ip-inventory
python3 -m venv .venv
source .venv/bin/activate   # Windows: .\.venv\Scripts\Activate.ps1

pip install .               # Standard install via setup.py / pyproject.toml
# Or for active development:
pip install -e ".[dev]"
```

**Or directly from GitHub in one command (no manual clone needed):**

```bash
pip install "git+https://github.com/VictorAzariah/surface-ip-inventory.git"

# Or isolated with pipx (recommended for global CLI tools on Kali Linux / macOS / Windows):
pipx install "git+https://github.com/VictorAzariah/surface-ip-inventory.git"
```

Once installed with Method 2, you can run the tool from **any directory** using either:

```bash
surface-ip-inventory --version
surface-ip-inventory providers
surface-ip-inventory queries --shodan
surface-ip-inventory queries --fofa
surface-ip-inventory collect --provider shodan --query 'http.html:"WordPress"' --scope scope.json

# Or as a Python module:
python -m surface_ip_inventory providers
```

> **Note:** On modern Python (3.12+/3.13+), `pip install .` (which invokes `setup.py` via `setuptools.build_meta`) is preferred over legacy `python setup.py install`, which setuptools has deprecated.

### Keeping Up to Date (`--update`)

Fetch and apply updates directly from GitHub at any time:

```bash
surface-ip-inventory --update
# Or from a source clone:
python main.py --update
```

- **Git clone / editable install:** Fetches `origin` (with tags), verifies a clean working tree, fast-forwards safely (`git pull --ff-only`), and refreshes dependencies if `requirements.txt`, `setup.py`, or `pyproject.toml` changed. Never overwrites local changes or `.env` / `scope.json` / `results/`.
- **pip / pipx install:** Checks the latest GitHub Release tag and upgrades via `pip install --upgrade git+https://github.com/VictorAzariah/surface-ip-inventory.git` (or prints the `pipx upgrade` command inside a `pipx` environment).
- **Kali Linux / Debian (PEP 668):** Never silently forces system Python modifications. If an `externally-managed-environment` is detected, it prints clean `pipx`, `venv`, and explicit `--update --break-system-packages` opt-in commands (and still detects & fast-forwards git checkouts when run from the repo directory).

To run the unit test suite (works with either method):

```bash
pip install -r requirements-dev.txt
pytest -v
```

---

## 6. API Key Configuration

Copy `.env.example` to `.env` and fill in only the providers you plan to use:

**Windows (PowerShell):**

```powershell
Copy-Item .env.example .env
```

**Kali Linux:**

```bash
cp .env.example .env
```

Edit `.env`:

```env
SHODAN_API_KEY=your_shodan_api_key
FOFA_EMAIL=your_fofa_email_optional
FOFA_KEY=your_fofa_api_key
CENSYS_API_ID=your_censys_v2_api_id
CENSYS_API_SECRET=your_censys_v2_api_secret
ZOOMEYE_API_KEY=your_zoomeye_api_key

# Optional: Censys Platform API v3 Personal Access Token
# CENSYS_API_TOKEN=your_censys_v3_pat
# CENSYS_ORG_ID=your_org_uuid_optional

# Optional: default queries for `collect --all`
# SHODAN_QUERY=http.html:"WordPress"
# FOFA_QUERY=body="WordPress"
# CENSYS_QUERY=services.http.response.body: "WordPress"
# ZOOMEYE_QUERY=app="WordPress"
```

Verify which providers are configured (never prints secret values):

```bash
python main.py providers
```

### Pass API keys directly on the CLI (optional)

You can also pass credentials directly via flags on `collect` and `providers` (CLI flags override environment variables and `.env`):

| CLI Flag | Overrides Env Var |
| :--- | :--- |
| `--shodan-key <KEY>` | `SHODAN_API_KEY` |
| `--fofa-key <KEY>` | `FOFA_KEY` |
| `--fofa-email <EMAIL>` | `FOFA_EMAIL` (optional) |
| `--censys-id <ID>` | `CENSYS_API_ID` |
| `--censys-secret <SECRET>` | `CENSYS_API_SECRET` |
| `--censys-token <TOKEN>` | `CENSYS_API_TOKEN` (Platform v3) |
| `--censys-org-id <ORG_ID>` | `CENSYS_ORG_ID` (optional) |
| `--zoomeye-key <KEY>` | `ZOOMEYE_API_KEY` |

```bash
surface-ip-inventory collect --provider shodan --shodan-key YOUR_KEY --query 'http.html:"WordPress"'
surface-ip-inventory collect --provider fofa --fofa-key YOUR_KEY --query 'body="WordPress"'

# Free mode (no API keys required — uses URLScan.io + HackerTarget):
surface-ip-inventory collect --provider urlscan --query 'page.domain:example.com'
surface-ip-inventory collect --provider hackertarget --query example.com
surface-ip-inventory collect --all --query example.com
```

> **Security:** `.env` and `scope.json` are excluded in `.gitignore`. On shared systems, prefer `.env` or environment variables over CLI flags, since command-line arguments can appear in shell history or process listings. Keys passed via CLI flags are still automatically redacted from logs and `errors.log`.

---

## 7. Scope Configuration & Authorization

`--scope scope.json` is **optional**. When provided, it restricts saved IPs to only the listed CIDRs, ASNs, and domains; when omitted, all valid IPs returned by your API query are saved and tagged as `unscoped` in `summary.csv` and `summary.json`.

To enable scope filtering, copy `scope.json.example` to `scope.json`:

**Windows (PowerShell):**

```powershell
Copy-Item scope.json.example scope.json
```

**Kali Linux:**

```bash
cp scope.json.example scope.json
```

Edit `scope.json` to list only your authorized infrastructure:

```json
{
  "cidrs": [
    "203.0.113.0/24",
    "2001:db8::/32"
  ],
  "asns": [
    "AS64500"
  ],
  "domains": [
    "example.com"
  ]
}
```

### How scope matching works

An API record is kept **only** if at least one of the following matches `scope.json`:

1. **CIDR**: The validated IPv4 or IPv6 address falls within a listed CIDR block.
2. **ASN**: The ASN reported by the provider API matches a listed ASN (e.g., `AS64500`).
3. **Domain**: A hostname or domain reported by the provider API equals a listed domain or is a subdomain of it (e.g., `www.example.com` matches `example.com`, while `notexample.com` does **not**).

The loader rejects:
- Missing or empty `scope.json` files.
- Unrestricted network prefixes (`0.0.0.0/0`, `::/0`, IPv4 `< /8`, IPv6 `< /16`).
- Wildcard-only domains (`*`) or bare TLDs (`com`).

### Authorization acknowledgement

When running in an interactive terminal, `collect` displays the loaded scope and asks you to type `YES` before contacting any API. In automated/non-interactive shells, pass `--authorized` explicitly to acknowledge authorization.

---

## 8. Usage Examples

### List providers and configuration status

```bash
python main.py providers
```

### List Shodan and FOFA query types (separate options)

```bash
# List all Shodan search filters and example queries
python main.py queries --shodan

# List all FOFA operators, fields, and example queries
python main.py queries --fofa

# List both catalogs
python main.py queries --all

# Filter by category or keyword
python main.py queries --shodan --category http
python main.py queries --fofa --category tls
python main.py queries --shodan --search wordpress

# List available category names or export as JSON
python main.py queries --fofa --list-categories
python main.py queries --all --json
```

### Collect from Shodan

```bash
python main.py collect --provider shodan --query 'http.html:"WordPress"' --scope scope.json
```

On Windows PowerShell, quote strings containing inner double quotes like this:

```powershell
python main.py collect --provider shodan --query 'http.html:\"WordPress\"' --scope scope.json
```

(Or set `SHODAN_QUERY=http.html:"WordPress"` in `.env` or use `--queries-file queries.json` to avoid shell-quoting quirks.)

### Collect from FOFA

```bash
python main.py collect --provider fofa --query 'body="WordPress"' --scope scope.json
```

### Collect from multiple providers with provider-specific queries

```bash
python main.py collect \
  --providers shodan,fofa \
  --shodan-query 'http.html:"WordPress"' \
  --fofa-query 'body="WordPress"' \
  --scope scope.json \
  --max-results 200 \
  --output results/ips.txt
```

### Collect from all configured providers

Set `SHODAN_QUERY`, `FOFA_QUERY`, `CENSYS_QUERY`, and/or `ZOOMEYE_QUERY` in `.env` (or pass `--queries-file queries.json`):

```json
{
  "shodan": "http.html:\"WordPress\"",
  "fofa": "body=\"WordPress\"",
  "censys": "services.http.response.body: \"WordPress\"",
  "zoomeye": "app=\"WordPress\""
}
```

Then run:

```bash
python main.py collect --all --queries-file queries.json --scope scope.json
```

### Additional options

| Flag | Description |
| :--- | :--- |
| `--no-banner` | Hide the ASCII art banner in terminal output (global option). |
| `--scope <path>` | Optional `scope.json` file to restrict saved IPs to authorized CIDRs, ASNs, and domains. |
| `--output <path>` | Custom output path for the clean IP list (default: `results/ips.txt`). Supporting files are written in the same directory. |
| `--append` | Merge new in-scope IPs with existing valid IPs in `--output` while removing duplicates (including IPv4-mapped IPv6 and uncompressed IPv6 variants) and keeping the file sorted. |
| `--max-results <int>` | Maximum raw records to fetch per provider (default: `100` or `DEFAULT_MAX_RESULTS`). |
| `--top <int>` | Number of IPs displayed per provider in the terminal summary (default: `10`). |
| `--timeout <float>` | Per-request HTTP timeout in seconds (default: `20`). |
| `--env-file <path>` | Load credentials from a specific `.env` file. |
| `--authorized` | Explicitly confirm authorization for `--scope` (required in non-interactive shells). |
| `--verbose` | Enable debug logging (API credentials remain redacted). |

### Example terminal summary

```text
========================================
       OSINT IP COLLECTION TOOL
========================================

Provider       : Shodan
Search Query   : http.html:"WordPress"
Status         : ok
Total Results  : 102
Collected IPs  : 2
Duplicates     : 1
Out-of-Scope   : 99

Top Matching IPs:
203.0.113.20             9
203.0.113.5              2

Output:
results/ips.txt
========================================
```

---

## 9. Output Files

All output directories are created automatically.

| File | Contents |
| :--- | :--- |
| `results/ips.txt` | **Primary output.** Strictly unique, valid, in-scope IPv4/IPv6 addresses, one per line, sorted numerically (IPv4 before IPv6). No headers, comments, provider names, or banners. |
| `results/summary.csv` | Consolidated metadata per IP: `ip`, `ip_version`, `providers`, `api_facet_count` (blank when unavailable from the API), `provider_facet_counts`, `observed_records`, `scope_matches`, `asns`, `domains`, `ports`, `orgs`. |
| `results/summary.json` | Machine-readable run statistics, scope summary, per-provider totals, and error records. |
| `results/errors.log` | Timestamped provider errors and failed requests with API credentials redacted. Refreshed on each run. |

---

## 10. Troubleshooting

- **`Scope error: Scope file not found`**: Copy `scope.json.example` to `scope.json`, edit it with your authorized ranges, and pass `--scope scope.json`.
- **`CIDR ... is too broad`**: Unrestricted ranges such as `0.0.0.0/0` and `::/0` are blocked by design. Specify only your authorized CIDRs, ASNs, or domains.
- **Shodan returns HTTP `403` on `/shodan/host/search`**: Some free Shodan API plans restrict `/shodan/host/search` results while still allowing `/shodan/host/count`. The tool logs the 403 warning and still exports any valid in-scope facet IPs returned by `/shodan/host/count`.
- **FOFA returns `error: true`**: Check your `FOFA_KEY` quota, field permissions, and query syntax. Some account tiers restrict fields or page sizes.
- **Censys returns HTTP `401` or `403`**: If using Censys Platform v3, set `CENSYS_API_TOKEN` (and `CENSYS_ORG_ID` if required by your account) instead of legacy `CENSYS_API_ID`/`CENSYS_API_SECRET`.
- **ZoomEye returns a non-`60000` code**: Verify your API key and remaining quota on your ZoomEye profile page.
- **HTTP `429` rate limits**: The client automatically retries with exponential backoff and honors `Retry-After`. Reduce `--max-results` or wait for your quota window to reset.
- **PowerShell double-quote stripping**: In Windows PowerShell, prefer setting queries in `.env` or a `queries.json` file with `--queries-file` when queries contain embedded double quotes.

---

## 11. Official API Documentation Links

- **Shodan REST API**: https://developer.shodan.io/api
- **FOFA Search API**: https://en.fofa.info/api
- **Censys Platform API**: https://docs.censys.com/reference/get-started#/
- **ZoomEye API**: https://www.zoomeye.ai/doc

---

## 12. Responsible-Use Disclaimer

`surface-ip-inventory` is intended strictly for **authorized security assessments, asset inventory, defensive monitoring, and research** against systems you own or have explicit written permission to evaluate. Users are solely responsible for complying with applicable laws, regulations, contractual agreements, and each provider's Terms of Service and API usage limits. The authors assume no liability for misuse or unauthorized use of this software.

---

## Contributing & Security

- Contributions (new official API adapters, bug fixes, docs) are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).
- To report a security issue privately, see [SECURITY.md](SECURITY.md).
- Found this tool useful? Consider starring the repo or opening an [issue](https://github.com/VictorAzariah/surface-ip-inventory/issues) for feature requests and provider suggestions.

---

## License

Released under the [MIT License](LICENSE).
