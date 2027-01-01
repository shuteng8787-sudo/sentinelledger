"""D3 RegDiff: US Federal Register AI, Compute Export-Control & Copyright Compliance Radar."""

from __future__ import annotations

import html
import json
import os
import re
import sys
import urllib.parse
import urllib.request
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
PUBLIC_DIR = BASE_DIR / "public"
LATEST_FILE = DATA_DIR / "reg_latest.json"
HISTORY_FILE = DATA_DIR / "reg_history.json"
DIFFS_FILE = DATA_DIR / "reg_diffs.json"
SHANGHAI_TZ = timezone(timedelta(hours=8))

SCHEMA_VERSION = "d3-reg-v2"
DEFAULT_LOOKBACK_DAYS = 90


def shanghai_now(now_dt: datetime | None = None) -> datetime:
    ref = now_dt or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    return ref.astimezone(SHANGHAI_TZ)


def shanghai_date_str(now_dt: datetime | None = None) -> str:
    return shanghai_now(now_dt).strftime("%Y-%m-%d")

QUERIES = [
    '"artificial intelligence"',
    "advanced computing semiconductor export",
    '"generative AI" OR "deepfake"',
    '"algorithmic" OR "machine learning"',
]

AI_RELEVANCE_RE = re.compile(
    r"\b(?:artificial\s+intelligence|generative\s+ai|\bai\b|machine\s+learning|large\s+language\s+model|"
    r"foundation\s+model|frontier\s+model|deepfake|synthetic\s+media|algorithmic|automated\s+decision|"
    r"semiconductor|advanced\s+computing|export\s+administration\s+regulations|entity\s+list|"
    r"bureau\s+of\s+industry\s+and\s+security|chips\s+and\s+science|neural\s+network|autonomous\s+system|"
    r"training\s+data|copyright(?:ability)?\b.{0,40}\b(?:ai|generative|training)|"
    r"(?:ai|generative|training)\b.{0,40}\bcopyright(?:ability)?)\b",
    re.I,
)


def is_relevant_doc(title: str, abstract: str, agencies: list[str]) -> bool:
    """Ensure title/abstract/agencies actually concern AI, compute/export controls, or algorithmic/training policy."""
    blob = f"{title} {abstract} {' '.join(agencies)}"
    return bool(AI_RELEVANCE_RE.search(blob))


def _make_opener() -> urllib.request.OpenerDirector:
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY")
    if proxy:
        return urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    return urllib.request.build_opener()


def classify_track(title: str, abstract: str, agencies: list[str]) -> str:
    blob = f"{title} {abstract} {' '.join(agencies)}".lower()
    if re.search(r"\b(?:export control|export administration|semiconductor|bis|industry and security|advanced computing|entity list)\b", blob):
        return "Compute & Export Control"
    if re.search(r"\b(?:copyright|training data|fair use|intellectual property)\b", blob):
        return "Copyright & Training Data"
    if re.search(r"\b(?:food and drug|fda|medical device|clinical|health care|hhs)\b", blob):
        return "Health & Bio AI"
    if re.search(r"\b(?:federal trade commission|ftc|enforcement|deceptive|antitrust|consumer)\b", blob):
        return "Consumer & Enforcement"
    if re.search(r"\b(?:nist|standards and technology|ai safety|red-team|watermark|risk management)\b", blob):
        return "AI Safety & Standards"
    return "General AI Policy"


def days_until(date_str: str | None, today: date | None = None) -> int | None:
    if not date_str:
        return None
    ref = today or shanghai_now().date()
    try:
        target = date.fromisoformat(date_str[:10])
    except ValueError:
        return None
    return (target - ref).days


def detect_diffs(prev_history: dict[str, Any], docs: list[dict[str, Any]], date_str: str) -> list[dict[str, Any]]:
    diffs: list[dict[str, Any]] = []
    for d in docs:
        num = d["document_number"]
        sig = f"{d.get('title')}|{d.get('type')}|{d.get('comments_close_on')}|{d.get('effective_on')}"
        prev = prev_history.get(num)
        if prev is None:
            if prev_history:
                diffs.append({"date": date_str, "change": "new_filing", "document_number": num, "title": d["title"], "track": d["track"]})
        elif prev.get("schema_version") != SCHEMA_VERSION:
            # Skip baseline schema migrations so newly added fields never inflate regulatory diffs.
            continue
        elif prev.get("sig") != sig:
            diffs.append({"date": date_str, "change": "updated_filing", "document_number": num, "title": d["title"], "track": d["track"]})
    return diffs


def _build_query_url(term: str, published_since: str | None = None) -> str:
    query_params: dict[str, Any] = {
        "per_page": 45,
        "order": "newest",
        "conditions[term]": term,
        "fields[]": [
            "document_number", "title", "type", "publication_date",
            "agencies", "abstract", "comments_close_on", "effective_on",
            "html_url", "cfr_references",
        ],
    }
    if published_since:
        query_params["conditions[publication_date][gte]"] = published_since
    params = urllib.parse.urlencode(query_params, doseq=True)
    return f"https://www.federalregister.gov/api/v1/documents.json?{params}"


def _fetch_query(opener: urllib.request.OpenerDirector, term: str, published_since: str | None = None) -> list[dict[str, Any]]:
    url = _build_query_url(term, published_since=published_since)
    req = urllib.request.Request(url, headers={"User-Agent": "SentinelLedger-RegDiff/1.0"})
    with opener.open(req, timeout=20) as resp:
        data = json.loads(resp.read().decode("utf-8", errors="replace"))
    return list(data.get("results") or [])


def _normalize_doc(raw: dict[str, Any], today: date) -> dict[str, Any]:
    title = str(raw.get("title") or "").strip()
    abstract = str(raw.get("abstract") or "").strip()
    agencies = [str(a.get("name") or "") for a in (raw.get("agencies") or []) if isinstance(a, dict) and a.get("name")]
    comments_close = raw.get("comments_close_on")
    effective_on = raw.get("effective_on")
    c_days = days_until(comments_close, today)
    e_days = days_until(effective_on, today)
    return {
        "document_number": str(raw.get("document_number") or ""),
        "title": title,
        "type": str(raw.get("type") or ""),
        "publication_date": str(raw.get("publication_date") or ""),
        "agencies": agencies,
        "track": classify_track(title, abstract, agencies),
        "abstract": abstract[:320],
        "comments_close_on": comments_close,
        "days_to_comment_close": c_days,
        "effective_on": effective_on,
        "days_to_effective": e_days,
        "html_url": str(raw.get("html_url") or ""),
        "cfr_references": [str(x) for x in (raw.get("cfr_references") or [])][:5],
    }


def render_html(payload: dict[str, Any]) -> str:
    s = payload["summary"]
    rows = []
    for d in payload["documents"][:100]:
        doc_no = html.escape(d["document_number"])
        title = html.escape(d["title"][:105])
        url = html.escape(d["html_url"])
        dtype = html.escape(d["type"])
        track = html.escape(d["track"])
        pub = html.escape(d["publication_date"])
        c_days = d.get("days_to_comment_close")
        e_days = d.get("days_to_effective")
        c_txt = f"{c_days}d ({html.escape(str(d.get('comments_close_on')))})" if isinstance(c_days, int) and c_days >= 0 else "Unverified"
        e_txt = f"{e_days}d ({html.escape(str(d.get('effective_on')))})" if isinstance(e_days, int) and e_days >= 0 else "Unverified"
        link_html = f'<a href="{url}" target="_blank" rel="noopener">{title}</a>' if url else title
        rows.append(
            f"<tr><td><code>{doc_no}</code></td><td>{dtype}</td><td>{track}</td><td>{pub}</td><td>{c_txt}</td><td>{e_txt}</td><td>{link_html}</td></tr>"
        )
    table_rows = "\n".join(rows)
    gen = html.escape(payload["generated_at"])
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>D3 · RegDiff — US AI & Export-Control Compliance Radar</title>
<style>
  :root {{ color-scheme:dark; --bg:#0b1018; --card:#121926; --line:#233047; --text:#e6edf7; --muted:#8fa3bf; --accent:#4da3ff; }}
  body {{ margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); }}
  .wrap {{ max-width:1180px; margin:0 auto; padding:28px 18px 56px; }}
  a {{ color:var(--accent); text-decoration:none; }}
  .kpi {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin:18px 0 22px; }}
  .box {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:12px 14px; }}
  .box small {{ color:var(--muted); display:block; font-size:12px; }}
  .box strong {{ font-size:1.35rem; }}
  .tbl-wrap {{ overflow-x:auto; background:var(--card); border:1px solid var(--line); border-radius:12px; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ padding:9px 10px; border-bottom:1px solid var(--line); text-align:left; }}
  th {{ color:var(--muted); background:#0f1623; white-space:nowrap; }}
  code {{ color:#9bd1ff; }}
  footer {{ margin-top:18px; color:var(--muted); font-size:12px; }}
</style>
</head>
<body>
<div class="wrap">
  <p><a href="../">← SentinelLedger Home</a></p>
  <h1>D3 · RegDiff — US Federal AI &amp; Export-Control Compliance Radar</h1>
  <p style="color:var(--muted)">Public-domain US Federal Register filings tracked for comment-close and effective-date countdowns. Generated: {gen}</p>
  <div class="kpi">
    <div class="box"><small>Documents Tracked</small><strong>{s['documents_tracked']}</strong></div>
    <div class="box"><small>Rules &amp; Proposed</small><strong>{s['rules_and_proposed']}</strong></div>
    <div class="box"><small>Open Comment Windows</small><strong>{s['open_comments_count']}</strong></div>
    <div class="box"><small>Urgent Deadlines (≤30d)</small><strong>{s['urgent_deadlines_30d']}</strong></div>
    <div class="box"><small>Export Control Hits</small><strong>{s['export_control_count']}</strong></div>
    <div class="box"><small>Diffs Today</small><strong>{s['diffs_today']}</strong></div>
  </div>
  <div class="tbl-wrap">
    <table>
      <thead><tr><th>Doc #</th><th>Type</th><th>Track</th><th>Published</th><th>Comments Close</th><th>Effective</th><th>Title</th></tr></thead>
      <tbody>{table_rows}</tbody>
    </table>
  </div>
  <footer>Source: US Federal Register API v1 (Public Domain). Informational compliance telemetry only; not legal advice.</footer>
</div>
</body>
</html>
"""


def main() -> int:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    PUBLIC_DIR.mkdir(parents=True, exist_ok=True)
    opener = _make_opener()
    now_utc = datetime.now(timezone.utc)
    now_cst = shanghai_now(now_utc)
    today = now_cst.date()
    date_str = now_cst.strftime("%Y-%m-%d")
    published_since = (today - timedelta(days=DEFAULT_LOOKBACK_DAYS)).isoformat()

    by_num: dict[str, dict[str, Any]] = {}
    for term in QUERIES:
        try:
            for raw in _fetch_query(opener, term, published_since=published_since):
                num = str(raw.get("document_number") or "")
                if num and num not in by_num:
                    doc = _normalize_doc(raw, today)
                    if is_relevant_doc(doc["title"], doc["abstract"], doc["agencies"]):
                        by_num[num] = doc
        except Exception:
            continue

    docs = sorted(by_num.values(), key=lambda d: d.get("publication_date") or "", reverse=True)[:100]

    prev_history: dict[str, Any] = {}
    if HISTORY_FILE.exists():
        try:
            loaded = json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                prev_history = loaded
        except Exception:
            prev_history = {}

    diffs_today = detect_diffs(prev_history, docs, date_str)
    existing_diffs: list[dict[str, Any]] = []
    if DIFFS_FILE.exists():
        try:
            loaded_d = json.loads(DIFFS_FILE.read_text(encoding="utf-8"))
            if isinstance(loaded_d, list):
                existing_diffs = [
                    row for row in loaded_d
                    if isinstance(row, dict) and row.get("date") != date_str
                ]
        except Exception:
            existing_diffs = []
    DIFFS_FILE.write_text(json.dumps((diffs_today + existing_diffs)[:500], ensure_ascii=False, indent=2), encoding="utf-8")

    for d in docs:
        sig = f"{d.get('title')}|{d.get('type')}|{d.get('comments_close_on')}|{d.get('effective_on')}"
        prev_history[d["document_number"]] = {"last_seen": date_str, "sig": sig, "schema_version": SCHEMA_VERSION}
    HISTORY_FILE.write_text(json.dumps(prev_history, ensure_ascii=False, indent=2), encoding="utf-8")

    summary = {
        "documents_tracked": len(docs),
        "rules_and_proposed": sum(1 for d in docs if d["type"] in ("Rule", "Proposed Rule")),
        "open_comments_count": sum(1 for d in docs if isinstance(d["days_to_comment_close"], int) and d["days_to_comment_close"] >= 0),
        "urgent_deadlines_30d": sum(
            1
            for d in docs
            if (isinstance(d["days_to_comment_close"], int) and 0 <= d["days_to_comment_close"] <= 30)
            or (isinstance(d["days_to_effective"], int) and 0 <= d["days_to_effective"] <= 30)
        ),
        "export_control_count": sum(1 for d in docs if d["track"] == "Compute & Export Control"),
        "diffs_today": len(diffs_today),
    }
    payload = {
        "generated_at": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "date_cst": date_str,
        "source": "US Federal Register API v1 (Public Domain)",
        "summary": summary,
        "documents": docs,
    }
    LATEST_FILE.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    (PUBLIC_DIR / "index.html").write_text(render_html(payload), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
