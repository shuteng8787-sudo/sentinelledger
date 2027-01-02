"""SentinelLedger (04 · D2 ExploitPulse) Cloud-Only Longtail Search Pages Builder.

Runs inside GitHub Actions `deploy-pages.yml` before `upload-pages-artifact` so daily-refreshed
longtail HTML pages never bloat local `.git` history (G6). Hard-capped at <= 60 total sitemap URLs
to prevent thin-page indexing penalties. Strictly preserves G1 isolation and G4 disclaimers/attributions.
"""

from __future__ import annotations

import argparse
import html
import importlib.util
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

OPS_DIR = Path(__file__).resolve().parent
ROOT_DIR = OPS_DIR.parent
DEFAULT_DATA_FILE = ROOT_DIR / "d2-exploit-pulse" / "data" / "exploits_latest.json"
DEFAULT_DIST_DIR = ROOT_DIR / "dist-site"
BASE_URL = "https://shuteng8787-sudo.github.io/sentinelledger"
SHANGHAI_TZ = timezone(timedelta(hours=8), name="Asia/Shanghai")

MAX_TOTAL_SITEMAP_URLS = 60
MAX_PACKAGE_PAGES = 30

DISCLAIMER_G4 = (
    "Objective open-data security telemetry from SentinelLedger (independent Layer-1 sandbox). "
    "Not security certification, endorsement, investment advice, or legal advice."
)
ATTRIBUTIONS_TEXT = (
    "OSV.dev / GHSA (CC BY 4.0) · "
    "CISA Known Exploited Vulnerabilities (KEV) Catalog (CC0 1.0 Public Domain; no endorsement implied) · "
    "FIRST EPSS (targeted CVE lookups with attribution)."
)


def package_slug(ecosystem: str, package: str) -> str:
    raw = f"{ecosystem}-{package}".lower()
    return re.sub(r"[^a-z0-9]+", "-", raw).strip("-")


def _load_configured_packages() -> list[tuple[str, str]]:
    col_path = ROOT_DIR / "d2-exploit-pulse" / "collector.py"
    if not col_path.exists():
        return []
    spec = importlib.util.spec_from_file_location("_d2_collector_pkgs", col_path)
    if spec is None or spec.loader is None:
        return []
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    pkgs = getattr(mod, "AI_STACK_PACKAGES", [])
    return [(str(e), str(p)) for e, p in pkgs]


def _base_css() -> str:
    return (
        ":root{color-scheme:dark;--bg:#0b1018;--card:#121926;--line:#233047;--text:#e6edf7;--muted:#8fa3bf;--accent:#4da3ff;--ok:#34d399;--warn:#fbbf24;--danger:#f87171}"
        "*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text);line-height:1.55}"
        ".wrap{max-width:1120px;margin:0 auto;padding:28px 18px 56px}a{color:var(--accent);text-decoration:none}"
        ".nav{font-size:13px;color:var(--muted);margin-bottom:14px}.kpi{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:12px;margin:18px 0 22px}"
        ".box{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}.box small{color:var(--muted);display:block;font-size:12px}.box strong{font-size:1.3rem}"
        ".tbl-wrap{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:12px}table{width:100%;border-collapse:collapse;font-size:13px}"
        "th,td{padding:9px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}th{color:var(--muted);background:#0f1623;white-space:nowrap}"
        "code{color:#9bd1ff;background:#0d141f;padding:1px 5px;border-radius:4px}.pill{display:inline-block;padding:2px 7px;border-radius:999px;font-size:11px;font-weight:600;border:1px solid var(--line)}"
        ".pill.kev{background:#3f151b;color:#fca5a5;border-color:#7f1d1d}.pill.unscored{background:#2d2209;color:#fde68a;border-color:#78350f}"
        ".cta{background:#13233d;border:1px solid #2b4c7e;padding:11px 14px;border-radius:10px;font-size:13px;margin:14px 0 18px}"
        "footer{margin-top:26px;padding-top:14px;border-top:1px solid var(--line);color:var(--muted);font-size:12px}"
    )


def _summarize_packages(
    advisories: list[dict[str, Any]],
    configured: list[tuple[str, str]],
) -> list[dict[str, Any]]:
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for eco, pkg in configured:
        grouped[(eco, pkg)] = []
    for adv in advisories:
        key = (str(adv.get("ecosystem") or "PyPI"), str(adv.get("package") or ""))
        if not key[1]:
            continue
        grouped.setdefault(key, []).append(adv)

    summaries: list[dict[str, Any]] = []
    for (eco, pkg), items in grouped.items():
        cves = {str(a.get("cve") or a.get("id") or "") for a in items if (a.get("cve") or a.get("id"))}
        epss_vals = [float(a["epss"]) for a in items if a.get("epss") is not None]
        kev_hits = sum(1 for a in items if a.get("in_cisa_kev"))
        high_epss = sum(1 for a in items if a.get("epss") is not None and float(a["epss"]) >= 0.10)
        unscored = sum(1 for a in items if a.get("epss") is None)
        spikes = sum(1 for a in items if a.get("velocity_spike"))
        max_epss = max(epss_vals) if epss_vals else 0.0
        slug = package_slug(eco, pkg)
        summaries.append({
            "ecosystem": eco,
            "package": pkg,
            "slug": slug,
            "advisories_count": len(items),
            "unique_cves": len(cves),
            "kev_hits": kev_hits,
            "high_epss_count": high_epss,
            "unscored_epss_count": unscored,
            "velocity_spikes": spikes,
            "max_epss": max_epss,
            "advisories": items,
        })

    summaries.sort(
        key=lambda r: (
            -r["kev_hits"],
            -r["high_epss_count"],
            -r["max_epss"],
            -r["unscored_epss_count"],
            -r["unique_cves"],
            r["ecosystem"],
            r["package"],
        )
    )
    return summaries[:MAX_PACKAGE_PAGES]


def _render_package_page(pkg_info: dict[str, Any], generated_at: str, date_cst: str) -> str:
    eco = html.escape(pkg_info["ecosystem"])
    pkg = html.escape(pkg_info["package"])
    slug = pkg_info["slug"]
    canonical = f"{BASE_URL}/packages/{slug}/"
    max_epss_txt = f"{pkg_info['max_epss'] * 100:.2f}%" if pkg_info["max_epss"] > 0 else "-"

    rows: list[str] = []
    for a in pkg_info["advisories"]:
        cid = html.escape(str(a.get("cve") or a.get("id") or "-"))
        epss_txt = f"{float(a['epss']) * 100:.2f}%" if a.get("epss") is not None else '<span class="pill unscored">Unscored</span>'
        delta = a.get("epss_delta") or 0
        delta_txt = f"{float(delta) * 100:+.2f}pp" if delta else "-"
        kev_txt = '<span class="pill kev">KEV</span>' if a.get("in_cisa_kev") else "-"
        spike_txt = "SPIKE" if a.get("velocity_spike") else "-"
        fixed = html.escape(str(a.get("fixed_version") or "-"))
        pub = html.escape(str(a.get("published") or "-"))
        summ = html.escape(str(a.get("summary") or "")[:130])
        rows.append(
            f"<tr><td><code>{cid}</code></td><td>{epss_txt}</td><td>{delta_txt}</td>"
            f"<td>{kev_txt}</td><td>{spike_txt}</td><td><code>{fixed}</code></td><td>{pub}</td><td>{summ}</td></tr>"
        )
    tbody = "\n".join(rows) if rows else (
        '<tr><td colspan="8">No tracked 2024+ advisories in the latest snapshot for this package.</td></tr>'
    )

    json_ld = json.dumps(
        {
            "@context": "https://schema.org",
            "@type": "TechArticle",
            "headline": f"{pkg_info['ecosystem']}:{pkg_info['package']} CVE, CISA KEV & EPSS Security Check",
            "description": f"Daily OSV.dev, CISA KEV, and FIRST EPSS exploit-velocity telemetry for {pkg_info['ecosystem']} package {pkg_info['package']}.",
            "url": canonical,
            "dateModified": generated_at,
            "publisher": {"@type": "Organization", "name": "SentinelLedger"},
        },
        ensure_ascii=False,
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>{eco}:{pkg} CVE, CISA KEV &amp; EPSS Security Check | SentinelLedger</title>
<meta name="description" content="Exploit-velocity health check for {eco} package {pkg}: {pkg_info['unique_cves']} CVEs, {pkg_info['kev_hits']} CISA KEV hits, {pkg_info['unscored_epss_count']} unscored EPSS blind spots." />
<link rel="canonical" href="{canonical}" />
<script type="application/ld+json">{json_ld}</script>
<style>{_base_css()}</style>
</head>
<body>
<div class="wrap">
  <div class="nav"><a href="../../">SentinelLedger</a> / <a href="../../d2/">D2 ExploitPulse</a> / <a href="../">AI Stack Packages</a> / <strong>{eco}:{pkg}</strong></div>
  <h1>{eco}: <code>{pkg}</code> — AI Package Security Check</h1>
  <p style="color:var(--muted)">Snapshot: <code>{html.escape(date_cst)}</code> (UTC: <code>{html.escape(generated_at)}</code>) · Cross-referenced across OSV.dev, CISA KEV, and FIRST EPSS.</p>
  <div class="kpi">
    <div class="box"><small>Tracked Advisories</small><strong>{pkg_info['advisories_count']}</strong></div>
    <div class="box"><small>Unique CVEs</small><strong>{pkg_info['unique_cves']}</strong></div>
    <div class="box"><small>CISA KEV Hits</small><strong>{pkg_info['kev_hits']}</strong></div>
    <div class="box"><small>Max EPSS</small><strong>{max_epss_txt}</strong></div>
    <div class="box"><small>High EPSS (&ge;10%)</small><strong>{pkg_info['high_epss_count']}</strong></div>
    <div class="box"><small>Unscored EPSS Blind Spots</small><strong>{pkg_info['unscored_epss_count']}</strong></div>
  </div>
  <div class="cta">
    <strong>Query via API / MCP (Free Open-Data Tier):</strong> Filter <code>{eco}:{pkg}</code> inside CI or DevSecOps agents &rarr;
    <a href="https://apify.com/veritydata/ai-stack-exploit-pulse" target="_blank" rel="noopener"><strong>Open ExploitPulse on Apify Store &rarr;</strong></a>
    · <a href="../../top-10-ai-stack-risks/">Compare Top-10 High-Risk AI Packages</a>
  </div>
  <p style="color:var(--muted);font-size:12px;">Triage rule: <code>Unscored</code> advisories (<code>unscored_epss_blind_spot</code>) await FIRST EPSS scoring and must <strong>not</strong> be auto-deprioritized below low-EPSS CVEs.</p>
  <div class="tbl-wrap">
    <table>
      <thead><tr><th>CVE / Advisory</th><th>EPSS</th><th>Delta</th><th>KEV</th><th>Spike</th><th>Fixed</th><th>Published</th><th>Summary</th></tr></thead>
      <tbody>{tbody}</tbody>
    </table>
  </div>
  <footer>
    <p>{html.escape(DISCLAIMER_G4)}</p>
    <p>Attributions: {html.escape(ATTRIBUTIONS_TEXT)}</p>
  </footer>
</div>
</body>
</html>
"""


def _render_top10_page(summaries: list[dict[str, Any]], generated_at: str, date_cst: str) -> str:
    top10 = summaries[:10]
    canonical = f"{BASE_URL}/top-10-ai-stack-risks/"
    rows: list[str] = []
    for idx, r in enumerate(top10, start=1):
        eco = html.escape(r["ecosystem"])
        pkg = html.escape(r["package"])
        max_epss_txt = f"{r['max_epss'] * 100:.2f}%" if r["max_epss"] > 0 else "-"
        rows.append(
            f"<tr><td>#{idx}</td><td><a href=\"../packages/{r['slug']}/\"><strong>{eco}:{pkg}</strong></a></td>"
            f"<td>{r['kev_hits']}</td><td>{r['high_epss_count']}</td><td>{max_epss_txt}</td>"
            f"<td>{r['unscored_epss_count']}</td><td>{r['unique_cves']}</td><td>{r['advisories_count']}</td></tr>"
        )
    tbody = "\n".join(rows)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Top-10 High-Risk AI Stack Packages (KEV &amp; EPSS Comparison) | SentinelLedger</title>
<meta name="description" content="Side-by-side CVE, CISA KEV, FIRST EPSS, and unscored blind-spot comparison across the top 10 highest-risk PyPI and npm AI packages." />
<link rel="canonical" href="{canonical}" />
<style>{_base_css()}</style>
</head>
<body>
<div class="wrap">
  <div class="nav"><a href="../">SentinelLedger</a> / <a href="../d2/">D2 ExploitPulse</a> / <a href="../packages/">All 30 Packages</a> / <strong>Top-10 Risk Comparison</strong></div>
  <h1>Top-10 High-Risk AI Production-Stack Packages</h1>
  <p style="color:var(--muted)">Ranked deterministically by CISA KEV hits, High EPSS (&ge;10%) count, peak EPSS score, and unscored EPSS blind spots. Snapshot: <code>{html.escape(date_cst)}</code> (UTC: <code>{html.escape(generated_at)}</code>).</p>
  <div class="cta">
    <strong>Automate Dependency Triage:</strong> Run <code>ExploitPulse</code> on Apify (Free Tier) &rarr;
    <a href="https://apify.com/veritydata/ai-stack-exploit-pulse" target="_blank" rel="noopener"><strong>Try on Apify Store &rarr;</strong></a>
  </div>
  <div class="tbl-wrap">
    <table>
      <thead><tr><th>Rank</th><th>Package</th><th>CISA KEV</th><th>High EPSS (&ge;10%)</th><th>Peak EPSS</th><th>Unscored EPSS</th><th>Unique CVEs</th><th>Advisories</th></tr></thead>
      <tbody>{tbody}</tbody>
    </table>
  </div>
  <footer>
    <p>{html.escape(DISCLAIMER_G4)}</p>
    <p>Attributions: {html.escape(ATTRIBUTIONS_TEXT)}</p>
  </footer>
</div>
</body>
</html>
"""


def _render_packages_index(summaries: list[dict[str, Any]], generated_at: str, date_cst: str) -> str:
    canonical = f"{BASE_URL}/packages/"
    rows: list[str] = []
    for r in summaries:
        eco = html.escape(r["ecosystem"])
        pkg = html.escape(r["package"])
        max_epss_txt = f"{r['max_epss'] * 100:.2f}%" if r["max_epss"] > 0 else "-"
        rows.append(
            f"<tr><td><code>{eco}</code></td><td><a href=\"./{r['slug']}/\"><strong>{pkg}</strong></a></td>"
            f"<td>{r['advisories_count']}</td><td>{r['unique_cves']}</td><td>{r['kev_hits']}</td>"
            f"<td>{r['high_epss_count']}</td><td>{r['unscored_epss_count']}</td><td>{max_epss_txt}</td></tr>"
        )
    tbody = "\n".join(rows)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>30 AI Stack Packages Security Health Index | SentinelLedger</title>
<meta name="description" content="Directory of 30 monitored PyPI and npm AI stack packages with OSV.dev CVE, CISA KEV, and FIRST EPSS exploit-velocity telemetry." />
<link rel="canonical" href="{canonical}" />
<style>{_base_css()}</style>
</head>
<body>
<div class="wrap">
  <div class="nav"><a href="../">SentinelLedger</a> / <a href="../d2/">D2 ExploitPulse</a> / <strong>AI Stack Packages ({len(summaries)})</strong></div>
  <h1>AI Stack Package Security Health Index ({len(summaries)} Packages)</h1>
  <p style="color:var(--muted)">Updated: <code>{html.escape(date_cst)}</code> (UTC: <code>{html.escape(generated_at)}</code>) · <a href="../top-10-ai-stack-risks/">View Top-10 Risk Comparison &rarr;</a></p>
  <div class="tbl-wrap">
    <table>
      <thead><tr><th>Ecosystem</th><th>Package</th><th>Advisories</th><th>Unique CVEs</th><th>KEV Hits</th><th>High EPSS</th><th>Unscored EPSS</th><th>Peak EPSS</th></tr></thead>
      <tbody>{tbody}</tbody>
    </table>
  </div>
  <footer>
    <p>{html.escape(DISCLAIMER_G4)}</p>
    <p>Attributions: {html.escape(ATTRIBUTIONS_TEXT)}</p>
  </footer>
</div>
</body>
</html>
"""


def build_longtail(
    data_file: Path = DEFAULT_DATA_FILE,
    dist_dir: Path = DEFAULT_DIST_DIR,
    max_sitemap_urls: int = MAX_TOTAL_SITEMAP_URLS,
) -> dict[str, Any]:
    if not data_file.exists():
        raise FileNotFoundError(f"ExploitPulse data file missing: {data_file}")
    payload = json.loads(data_file.read_text(encoding="utf-8", errors="replace"))
    generated_at = str(payload.get("generated_at") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    date_cst = str(payload.get("date_cst") or datetime.now(SHANGHAI_TZ).strftime("%Y-%m-%d"))
    advisories = payload.get("advisories") if isinstance(payload.get("advisories"), list) else []

    configured = _load_configured_packages()
    summaries = _summarize_packages(advisories, configured)

    dist_dir.mkdir(parents=True, exist_ok=True)
    pkg_root = dist_dir / "packages"
    pkg_root.mkdir(parents=True, exist_ok=True)

    # Cap longtail pages strictly so total sitemap URLs never exceed max_sitemap_urls (<= 60)
    base_urls = ["/", "/d1/", "/d2/", "/d3/"]
    longtail_cap = max(2, min(max_sitemap_urls, MAX_TOTAL_SITEMAP_URLS) - len(base_urls))
    max_pkg_pages = max(0, longtail_cap - 2)
    summaries = summaries[:max_pkg_pages]

    generated_paths: list[str] = []
    (pkg_root / "index.html").write_text(_render_packages_index(summaries, generated_at, date_cst), encoding="utf-8")
    generated_paths.append("/packages/")

    top10_dir = dist_dir / "top-10-ai-stack-risks"
    top10_dir.mkdir(parents=True, exist_ok=True)
    (top10_dir / "index.html").write_text(_render_top10_page(summaries, generated_at, date_cst), encoding="utf-8")
    generated_paths.append("/top-10-ai-stack-risks/")

    for pkg_info in summaries:
        pdir = pkg_root / pkg_info["slug"]
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "index.html").write_text(_render_package_page(pkg_info, generated_at, date_cst), encoding="utf-8")
        generated_paths.append(f"/packages/{pkg_info['slug']}/")

    all_urls = (base_urls + generated_paths)[:MAX_TOTAL_SITEMAP_URLS]
    lastmod = generated_at[:10] if len(generated_at) >= 10 else date_cst
    sm_items = "\n".join(f"  <url><loc>{BASE_URL}{u}</loc><lastmod>{lastmod}</lastmod></url>" for u in all_urls)
    (dist_dir / "sitemap.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"{sm_items}\n</urlset>\n",
        encoding="utf-8",
    )

    return {
        "ok": True,
        "package_pages": len(summaries),
        "longtail_pages": len(generated_paths),
        "sitemap_urls": len(all_urls),
        "dist_dir": str(dist_dir),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build SentinelLedger cloud-only longtail search pages (<=60 URLs).")
    ap.add_argument("--data-file", type=Path, default=DEFAULT_DATA_FILE)
    ap.add_argument("--dist-dir", type=Path, default=DEFAULT_DIST_DIR)
    ap.add_argument("--max-urls", type=int, default=MAX_TOTAL_SITEMAP_URLS)
    args = ap.parse_args(argv)
    res = build_longtail(data_file=args.data_file, dist_dir=args.dist_dir, max_sitemap_urls=args.max_urls)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
