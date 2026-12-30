# SentinelLedger

[![Live Portal](https://img.shields.io/badge/Live_Portal-GitHub_Pages-0f766e)](https://shuteng8787-sudo.github.io/sentinelledger/)
[![Release](https://img.shields.io/github/v/release/shuteng8787-sudo/sentinelledger)](https://github.com/shuteng8787-sudo/sentinelledger/releases)
[![Apify Actor](https://img.shields.io/badge/Apify-AI_Stack_Exploit_Pulse-blue)](https://apify.com/veritydata/ai-stack-exploit-pulse)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**AI-Era Security, Crawler Consent & Regulatory Compliance Telemetry** — an autonomous, time-compounding open-data ledger built strictly on public, commercially clean primary sources.

- **Live Portal**: <https://shuteng8787-sudo.github.io/sentinelledger/>
- **Edge JSON API**: `https://sentinelledger-api.veritylab.workers.dev` (Cloudflare Workers free tier, optional x402 Base USDC ready)

## What It Answers

- **Which major AI labs, docs, and media sites changed `/robots.txt`, `/llms.txt`, or `/.well-known/tdmrep.json` today?** → Daily SHA-256 policy snapshot & diff history (`/d1/`).
- **Which vulnerabilities in core PyPI & npm AI packages are actively exploited (CISA KEV) or spiking in FIRST EPSS vs. still unscored?** → Daily cross-referenced advisory radar (`/d2/`).
- **Which US federal AI, compute, and export-control filings currently have open public-comment windows?** → Structured Federal Register API v1 index (`/d3/`).

## 30-Second Local Check (Zero Auth)

```bash
# Inspect live ExploitPulse JSON directly
curl -s https://shuteng8787-sudo.github.io/sentinelledger/d2/data/exploits_latest.json | python -m json.tool

# Or clone and run the offline unit suites
git clone --depth 1 https://github.com/shuteng8787-sudo/sentinelledger.git
cd sentinelledger && python -m unittest discover -s d2-exploit-pulse/tests -v
```

## Three Tracks

| Track | Path | Signal | Source / License |
| :--- | :--- | :--- | :--- |
| **D1 · CrawlLedger** | [`/d1/`](https://shuteng8787-sudo.github.io/sentinelledger/d1/) | Daily SHA-256 snapshots & policy diffs of `/robots.txt` (10 AI bots), `/.well-known/tdmrep.json` (EU AI Act Art. 53), `/llms.txt`, and `/.well-known/agent.json` across curated global domains. | Direct public web endpoints (self-curated domain seed list; no third-party non-commercial ranking lists redistributed). |
| **D2 · ExploitPulse** | [`/d2/`](https://shuteng8787-sudo.github.io/sentinelledger/d2/) | Exploit-velocity tracking for 30 core AI production-stack packages (PyPI & npm), cross-referencing advisories with active-exploitation catalogs and EPSS probability spikes. | [OSV.dev](https://osv.dev/) / GHSA (CC BY 4.0), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (CC0 1.0 Public Domain, no endorsement implied), and [FIRST EPSS](https://www.first.org/epss/) (targeted CVE lookups with attribution). |
| **D3 · RegDiff** | [`/d3/`](https://shuteng8787-sudo.github.io/sentinelledger/d3/) | Structured US federal AI, compute/export-control, and copyright filings with comment-close & effective-date countdowns and daily snapshot diffs. | [US Federal Register API v1](https://www.federalregister.gov/developers/documentation/api/v1) (US Federal Public Domain). |

## API Endpoints

- `GET /v1/health`
- `GET /v1/d1/crawl?category=&bot=&has_llms_txt=&has_tdmrep=&q=`
- `GET /v1/d2/exploits?package=&kev_only=&min_epss=&spike_only=`
- `GET /v1/d3/regs?track=&type=&open_comments=&q=`

## Local Verification

```bash
python -m unittest discover -s d1-crawl-ledger/tests -v
python -m unittest discover -s d2-exploit-pulse/tests -v
python -m unittest discover -s d3-reg-diff/tests -v
node --test edge-worker/test/worker.test.js
```

## Disclaimer

SentinelLedger provides objective technical telemetry and public-record indexing for research and compliance monitoring. It does not constitute legal advice or security certification.
