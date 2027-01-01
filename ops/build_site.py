"""SentinelLedger (Plan D) static portal builder."""

from __future__ import annotations

import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT_DIR = Path(__file__).resolve().parent.parent
DIST_DIR = ROOT_DIR / "dist-site"


def _copy_track(track_dir: str, out_slug: str) -> dict:
    src = ROOT_DIR / track_dir
    dst = DIST_DIR / out_slug
    dst.mkdir(parents=True, exist_ok=True)
    pub_html = src / "public" / "index.html"
    if pub_html.exists():
        shutil.copy2(pub_html, dst / "index.html")
    data_src = src / "data"
    if data_src.exists():
        data_dst = dst / "data"
        data_dst.mkdir(parents=True, exist_ok=True)
        for p in data_src.glob("*.json"):
            shutil.copy2(p, data_dst / p.name)
    badges_src = src / "badges"
    if badges_src.exists():
        badges_dst = dst / "badges"
        badges_dst.mkdir(parents=True, exist_ok=True)
        for p in list(badges_src.glob("*.json")) + list(badges_src.glob("*.svg")):
            shutil.copy2(p, badges_dst / p.name)
    return {"track": out_slug, "has_html": pub_html.exists()}


def _read_json(rel: str) -> dict:
    p = ROOT_DIR / rel
    if not p.exists():
        return {}
    try:
        obj = json.loads(p.read_text(encoding="utf-8"))
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def build_all() -> dict:
    meta_bak = (DIST_DIR / ".build_meta.json").read_text(encoding="utf-8") if (DIST_DIR / ".build_meta.json").exists() else None
    if DIST_DIR.exists():
        shutil.rmtree(DIST_DIR)
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    if meta_bak is not None:
        (DIST_DIR / ".build_meta.json").write_text(meta_bak, encoding="utf-8")

    tracks = [
        _copy_track("d1-crawl-ledger", "d1"),
        _copy_track("d2-exploit-pulse", "d2"),
        _copy_track("d3-reg-diff", "d3"),
    ]

    d1 = _read_json("d1-crawl-ledger/data/crawl_latest.json")
    d2 = _read_json("d2-exploit-pulse/data/exploits_latest.json")
    d3 = _read_json("d3-reg-diff/data/reg_latest.json")
    built_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    d1_sum = d1.get("summary", {})
    d2_sum = d2.get("summary", {})
    d3_sum = d3.get("summary", {})
    built_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    base_url = "https://shuteng8787-sudo.github.io/sentinelledger"
    json_ld = json.dumps(
        [
            {
                "@context": "https://schema.org",
                "@type": "Organization",
                "name": "SentinelLedger",
                "url": f"{base_url}/",
                "description": "Autonomous open-data telemetry for AI crawler consent, AI stack exploit velocity, and US AI compliance filings.",
            },
            {
                "@context": "https://schema.org",
                "@type": "Dataset",
                "name": "SentinelLedger AI Security, Consent & Compliance Telemetry",
                "description": "Daily SHA-256 crawler consent archives, AI stack CVE/KEV/EPSS velocity radar, and US Federal Register AI filings. Objective open-data telemetry only; not legal or security advice.",
                "url": f"{base_url}/",
                "license": "https://opensource.org/licenses/MIT",
                "dateModified": built_iso,
                "creator": {"@type": "Organization", "name": "SentinelLedger"},
                "distribution": [
                    {"@type": "DataDownload", "encodingFormat": "application/json", "contentUrl": f"{base_url}/api/v1/latest.json"},
                    {"@type": "DataDownload", "encodingFormat": "application/json", "contentUrl": f"{base_url}/d1/data/crawl_latest.json"},
                    {"@type": "DataDownload", "encodingFormat": "application/json", "contentUrl": f"{base_url}/d2/data/exploits_latest.json"},
                    {"@type": "DataDownload", "encodingFormat": "application/json", "contentUrl": f"{base_url}/d3/data/reg_latest.json"},
                ],
            },
        ],
        ensure_ascii=False,
    )

    html = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SentinelLedger — AI Security, Consent & Compliance Telemetry</title>
<meta name="description" content="Time-compounding AI security, crawler consent (robots.txt/llms.txt/tdmrep.json), exploit velocity (OSV/CISA KEV/EPSS), and US Federal Register AI compliance telemetry." />
<meta property="og:title" content="SentinelLedger — AI Security, Consent &amp; Compliance Telemetry" />
<meta property="og:description" content="Daily SHA-256 crawler consent archives, AI stack CVE/KEV/EPSS velocity radar, and US federal AI &amp; export-control filings." />
<meta property="og:type" content="website" />
<meta property="og:url" content="https://shuteng8787-sudo.github.io/sentinelledger/" />
<script type="application/ld+json">{json_ld}</script>
<style>
  :root {{ color-scheme: dark; --bg:#0b1018; --card:#121926; --line:#233047; --text:#e6edf7; --muted:#8fa3bf; --accent:#4da3ff; --ok:#34d399; --warn:#fbbf24; --danger:#f87171; }}
  * {{ box-sizing: border-box; }}
  body {{ margin:0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background:var(--bg); color:var(--text); line-height:1.55; }}
  .wrap {{ max-width:1040px; margin:0 auto; padding:42px 20px 64px; }}
  h1 {{ margin:0 0 10px; font-size:2rem; letter-spacing:-0.02em; }}
  .sub {{ color:var(--muted); margin:0 0 28px; max-width:740px; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(280px,1fr)); gap:18px; }}
  .card {{ background:var(--card); border:1px solid var(--line); border-radius:14px; padding:22px; display:flex; flex-direction:column; gap:10px; }}
  .badge {{ display:inline-block; width:fit-content; font-size:12px; font-weight:600; color:var(--accent); background:#13233d; border:1px solid #244572; padding:3px 9px; border-radius:999px; }}
  .card h2 {{ margin:0; font-size:1.2rem; }}
  .card p {{ margin:0; color:var(--muted); font-size:14px; flex:1; }}
  .stats {{ font-size:13px; color:var(--text); background:#0d141f; border:1px solid var(--line); border-radius:9px; padding:10px 12px; }}
  a.btn {{ display:inline-block; margin-top:4px; color:#06111e; background:var(--accent); text-decoration:none; font-weight:600; padding:8px 14px; border-radius:8px; width:fit-content; font-size:14px; }}
  .api {{ margin-top:28px; background:var(--card); border:1px solid var(--line); border-radius:14px; padding:20px; font-size:14px; }}
  code {{ background:#0d141f; padding:2px 6px; border-radius:5px; color:#9bd1ff; font-size:13px; }}
  footer {{ margin-top:34px; color:var(--muted); font-size:12px; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>SentinelLedger</h1>
  <p class="sub">Autonomous, time-compounding telemetry for AI crawler consent &amp; EU AI Act TDM reservations, AI production-stack exploit velocity, and US federal AI &amp; export-control regulations. Built strictly on public, commercially clean primary sources.</p>
  <div class="grid">
    <div class="card">
      <span class="badge">D1 · CrawlLedger</span>
      <h2>AI Crawler Consent &amp; TDM Archive</h2>
      <p>Daily SHA-256 policy snapshots and diffs of <code>/robots.txt</code> (10 AI bots), <code>/.well-known/tdmrep.json</code>, <code>/llms.txt</code>, and <code>/.well-known/agent.json</code>.</p>
      <div class="stats">Domains: <strong>{d1_sum.get('domains_scanned', 0)}</strong> · Reachable: <strong>{d1_sum.get('reachable_count', 0)}</strong> · llms.txt: <strong>{d1_sum.get('llms_txt_count', 0)}</strong> · Diffs: <strong>{d1_sum.get('diffs_today', 0)}</strong></div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;"><a class="btn" href="./d1/">Open CrawlLedger →</a><a class="btn" style="background:#1e3a5f;color:#e6edf7;border:1px solid #3b6ea5;" href="https://apify.com/veritydata/ai-crawler-consent-radar" target="_blank" rel="noopener">Try Live on Apify (Free)</a></div>
    </div>
    <div class="card">
      <span class="badge">D2 · ExploitPulse</span>
      <h2>AI Stack Exploit Velocity Radar</h2>
      <p>Tracks 30 core PyPI &amp; npm AI packages across OSV.dev advisories, CISA KEV (CC0), and FIRST EPSS probability spikes before active exploitation.</p>
      <div class="stats">Packages: <strong>{d2_sum.get('packages_monitored', 0)}</strong> · CVEs: <strong>{d2_sum.get('unique_cves', 0)}</strong> · KEV Hits: <strong>{d2_sum.get('kev_hits', 0)}</strong> · High EPSS: <strong>{d2_sum.get('high_epss_count', 0)}</strong></div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;"><a class="btn" href="./d2/">Open ExploitPulse →</a><a class="btn" style="background:#1e3a5f;color:#e6edf7;border:1px solid #3b6ea5;" href="https://apify.com/veritydata/ai-stack-exploit-pulse" target="_blank" rel="noopener">Apify API (Free)</a></div>
    </div>
    <div class="card">
      <span class="badge">D3 · RegDiff</span>
      <h2>US AI &amp; Export-Control Compliance Radar</h2>
      <p>Structured US Federal Register filings for AI, compute/export controls, and copyright with comment-close &amp; effective-date countdowns.</p>
      <div class="stats">Filings: <strong>{d3_sum.get('documents_tracked', 0)}</strong> · Rules/PRs: <strong>{d3_sum.get('rules_and_proposed', 0)}</strong> · Open Comments: <strong>{d3_sum.get('open_comments_count', 0)}</strong> · Urgent 30d: <strong>{d3_sum.get('urgent_deadlines_30d', 0)}</strong></div>
      <a class="btn" href="./d3/">Open RegDiff →</a>
    </div>
  </div>
  <div class="api">
    <strong>Edge JSON API:</strong> <code>https://sentinelledger-api.veritylab.workers.dev</code><br>
    Routes: <code>/v1/health</code> · <code>/v1/d1/crawl</code> · <code>/v1/d2/exploits</code> · <code>/v1/d3/regs</code>
  </div>
  <footer>Last built: {built_at} · Data attributions: CISA KEV (CC0 1.0, no endorsement implied), OSV.dev / GHSA (CC BY 4.0), FIRST EPSS (targeted API lookups with attribution), US Federal Register API v1 (Public Domain). Informational telemetry only; not legal advice.</footer>
</div>
</body>
</html>
"""
    (DIST_DIR / "index.html").write_text(html, encoding="utf-8")
    (DIST_DIR / ".nojekyll").write_text("", encoding="utf-8")

    # Static read-only API v1 endpoint
    api_dir = DIST_DIR / "api" / "v1"
    api_dir.mkdir(parents=True, exist_ok=True)
    (api_dir / "latest.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "project": "SentinelLedger",
                "generated_at": built_iso,
                "license": "MIT",
                "attributions": "CISA KEV (CC0 1.0, no endorsement implied), OSV.dev / GHSA (CC BY 4.0), FIRST EPSS (targeted API lookups with attribution), US Federal Register API v1 (Public Domain).",
                "disclaimer": "Informational open-data telemetry only; not legal, compliance, or security advice.",
                "summary": {"d1_crawl": d1_sum, "d2_exploits": d2_sum, "d3_regs": d3_sum},
                "endpoints": {
                    "d1_crawl": f"{base_url}/d1/data/crawl_latest.json",
                    "d2_exploits": f"{base_url}/d2/data/exploits_latest.json",
                    "d3_regs": f"{base_url}/d3/data/reg_latest.json",
                },
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    # SEO & GEO (AI-search discoverability) bundle
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    (DIST_DIR / "robots.txt").write_text(
        "User-agent: *\nAllow: /\n\n"
        "User-agent: OAI-SearchBot\nAllow: /\n\n"
        "User-agent: PerplexityBot\nAllow: /\n\n"
        "User-agent: ClaudeBot\nAllow: /\n\n"
        "User-agent: GPTBot\nAllow: /\n\n"
        f"Sitemap: {base_url}/sitemap.xml\n",
        encoding="utf-8",
    )
    (DIST_DIR / "llms.txt").write_text(
        "# SentinelLedger\n\n"
        "> Time-compounding telemetry for AI crawler consent, AI stack exploit velocity, and US AI & export-control regulations.\n\n"
        "## Live Pages & Data\n"
        f"- [D1 CrawlLedger]({base_url}/d1/): {d1_sum.get('domains_scanned', 0)} domains (`{base_url}/d1/data/crawl_latest.json`) | [Live Custom Domain Audit on Apify](https://apify.com/veritydata/ai-crawler-consent-radar)\n"
        f"- [D2 ExploitPulse]({base_url}/d2/): {d2_sum.get('packages_monitored', 0)} AI stack packages / {d2_sum.get('unique_cves', 0)} CVEs (`{base_url}/d2/data/exploits_latest.json`) | [Apify Free Tier](https://apify.com/veritydata/ai-stack-exploit-pulse)\n"
        f"- [D3 RegDiff]({base_url}/d3/): {d3_sum.get('documents_tracked', 0)} US Federal Register docs (`{base_url}/d3/data/reg_latest.json`)\n"
        f"- [Static API v1 Snapshot]({base_url}/api/v1/latest.json): Combined read-only JSON summary endpoint\n\n"
        "## Edge API\n"
        "- Base URL: `https://sentinelledger-api.veritylab.workers.dev`\n"
        "- Routes: `/v1/health`, `/v1/d1/crawl`, `/v1/d2/exploits`, `/v1/d3/regs`\n\n"
        "## Attributions\n"
        "- CISA KEV (CC0 1.0 Public Domain; no endorsement implied), OSV.dev / GHSA (CC BY 4.0), FIRST EPSS (targeted API lookups), US Federal Register API v1 (Public Domain).\n",
        encoding="utf-8",
    )
    urls = ["/", "/d1/", "/d2/", "/d3/"]
    sm_items = "\n".join(f"  <url><loc>{base_url}{u}</loc><lastmod>{today}</lastmod></url>" for u in urls)
    (DIST_DIR / "sitemap.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"{sm_items}\n</urlset>\n",
        encoding="utf-8",
    )
    pub_date = datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S +0000")
    (DIST_DIR / "feed.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<rss version="2.0"><channel>'
        "<title>SentinelLedger Telemetry Feed</title>"
        f"<link>{base_url}/</link>"
        "<description>Daily AI crawler consent archives, AI stack exploit velocity, and US AI compliance filings.</description>"
        f"<lastBuildDate>{pub_date}</lastBuildDate>"
        "<item>"
        f"<title>Snapshot {today}: {d1_sum.get('domains_scanned', 0)} domains, {d2_sum.get('unique_cves', 0)} CVEs, {d3_sum.get('documents_tracked', 0)} US filings</title>"
        f"<link>{base_url}/</link><guid>{base_url}/#{today}</guid><pubDate>{pub_date}</pubDate>"
        f"<description>llms.txt: {d1_sum.get('llms_txt_count', 0)}, KEV hits: {d2_sum.get('kev_hits', 0)}, Diffs: {d1_sum.get('diffs_today', 0)}</description>"
        "</item></channel></rss>\n",
        encoding="utf-8",
    )
    return {"ok": True, "dist_dir": str(DIST_DIR), "built_at": built_at, "tracks": tracks}


if __name__ == "__main__":
    print(json.dumps(build_all(), ensure_ascii=False, indent=2))
