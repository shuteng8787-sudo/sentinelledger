"""D1 CrawlLedger: Daily SHA-256 archive & diff of AI crawler consent files."""

from __future__ import annotations

import hashlib
import html
import json
import os
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
PUBLIC_DIR = BASE_DIR / "public"
LATEST_FILE = DATA_DIR / "crawl_latest.json"
HISTORY_FILE = DATA_DIR / "snapshots_history.json"
DIFFS_FILE = DATA_DIR / "crawl_diffs.json"
SHANGHAI_TZ = timezone(timedelta(hours=8))


def shanghai_date_str(now_dt: datetime | None = None) -> str:
    ref = now_dt or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    return ref.astimezone(SHANGHAI_TZ).strftime("%Y-%m-%d")

AI_BOTS = [
    "GPTBot",
    "OAI-SearchBot",
    "ClaudeBot",
    "PerplexityBot",
    "Google-Extended",
    "CCBot",
    "Applebot-Extended",
    "Meta-ExternalAgent",
    "Amazonbot",
    "Bytespider",
]

# Self-curated high-signal global seed domains (no non-commercial ranking lists redistributed).
SEED_DOMAINS: list[tuple[str, str]] = [
    ("openai.com", "ai_labs"),
    ("anthropic.com", "ai_labs"),
    ("docs.anthropic.com", "ai_labs"),
    ("deepmind.google", "ai_labs"),
    ("huggingface.co", "ai_labs"),
    ("cursor.com", "ai_labs"),
    ("github.com", "dev_docs"),
    ("docs.github.com", "dev_docs"),
    ("developers.cloudflare.com", "dev_docs"),
    ("docs.stripe.com", "dev_docs"),
    ("developer.mozilla.org", "dev_docs"),
    ("learn.microsoft.com", "dev_docs"),
    ("cloud.google.com", "dev_docs"),
    ("aws.amazon.com", "dev_docs"),
    ("pypi.org", "dev_docs"),
    ("npmjs.com", "dev_docs"),
    ("stackoverflow.com", "dev_docs"),
    ("arxiv.org", "dev_docs"),
    ("cloudflare.com", "saas_cloud"),
    ("stripe.com", "saas_cloud"),
    ("vercel.com", "saas_cloud"),
    ("supabase.com", "saas_cloud"),
    ("notion.so", "saas_cloud"),
    ("linear.app", "saas_cloud"),
    ("figma.com", "saas_cloud"),
    ("atlassian.com", "saas_cloud"),
    ("apify.com", "saas_cloud"),
    ("shopify.com", "saas_cloud"),
    ("nytimes.com", "news_media"),
    ("reuters.com", "news_media"),
    ("bbc.com", "news_media"),
    ("theguardian.com", "news_media"),
    ("wired.com", "news_media"),
    ("techcrunch.com", "news_media"),
    ("theverge.com", "news_media"),
    ("bloomberg.com", "news_media"),
    ("ft.com", "news_media"),
    ("economist.com", "news_media"),
    ("nature.com", "news_media"),
    ("wikipedia.org", "news_media"),
    ("reddit.com", "news_media"),
    ("amazon.com", "ecommerce"),
    ("ebay.com", "ecommerce"),
    ("etsy.com", "ecommerce"),
    ("walmart.com", "ecommerce"),
]


def _make_opener() -> urllib.request.OpenerDirector:
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY")
    if proxy:
        return urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    return urllib.request.build_opener()


def parse_robots_txt(text: str, bots: list[str] | None = None) -> dict[str, str]:
    """Parse robots.txt directives for target AI bots (allow / disallow / partial / unspecified)."""
    target_bots = bots or AI_BOTS
    groups: dict[str, list[tuple[str, str]]] = {}
    current_agents: list[str] = []
    saw_rule = False

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        field, val = line.split(":", 1)
        key = field.strip().lower()
        value = val.strip()
        if key == "user-agent":
            if saw_rule:
                current_agents = []
                saw_rule = False
            agent = value.lower()
            current_agents.append(agent)
            groups.setdefault(agent, [])
        elif key in ("allow", "disallow") and current_agents:
            saw_rule = True
            for agent in current_agents:
                groups.setdefault(agent, []).append((key, value))

    def evaluate(rules: list[tuple[str, str]]) -> str:
        disallow_all = any(k == "disallow" and v == "/" for k, v in rules)
        allow_all = any(k == "allow" and v == "/" for k, v in rules)
        has_disallow = any(k == "disallow" and v != "" for k, v in rules)
        has_allow = any(k == "allow" and v != "" for k, v in rules)
        if disallow_all and not (allow_all and not has_allow):
            if has_allow:
                return "partial"
            return "disallow"
        if disallow_all:
            return "disallow"
        if has_disallow:
            return "partial"
        if allow_all or has_allow:
            return "allow"
        if rules:
            return "allow"
        return "unspecified"

    wildcard_rules = groups.get("*", [])
    result: dict[str, str] = {}
    for bot in target_bots:
        bl = bot.lower()
        if bl in groups:
            result[bot] = evaluate(groups[bl])
        elif wildcard_rules:
            result[bot] = evaluate(wildcard_rules)
        else:
            result[bot] = "unspecified"
    return result


def compute_policy_hash(record: dict[str, Any]) -> str:
    payload = {
        "bot_policies": record.get("bot_policies", {}),
        "llms_txt_sha": record.get("llms_txt", {}).get("sha256"),
        "tdmrep_sha": record.get("tdmrep", {}).get("sha256"),
        "agent_json_sha": record.get("agent_json", {}).get("sha256"),
        "x_robots_tag": record.get("x_robots_tag"),
        "content_signal": record.get("content_signal"),
    }
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _clean_aux_status(status: Any) -> bool:
    """True ONLY for definitive HTTP existence responses — excludes 403/429 WAF/rate-limit, 5xx, and timeouts."""
    return isinstance(status, int) and status in (200, 204, 301, 302, 404, 410)


def diff_snapshots(prev_history: dict[str, Any], current_records: list[dict[str, Any]], date_str: str) -> list[dict[str, Any]]:
    diffs: list[dict[str, Any]] = []
    for rec in current_records:
        dom = rec["domain"]
        if not rec.get("reachable"):
            continue
        prev = prev_history.get(dom)
        if not isinstance(prev, dict):
            continue
        if prev.get("policy_sha256") == rec.get("policy_sha256"):
            continue
        changed_fields: list[str] = []
        bot_changes = {}
        prev_robots_ok = prev.get("robots_fetch_state", "ok") == "ok"
        cur_robots_ok = rec.get("robots_fetch_state", "ok") == "ok"
        if prev_robots_ok and cur_robots_ok:
            old_bots = prev.get("bot_policies", {})
            new_bots = rec.get("bot_policies", {})
            for bot in AI_BOTS:
                if old_bots.get(bot) != new_bots.get(bot):
                    bot_changes[bot] = {"from": old_bots.get(bot), "to": new_bots.get(bot)}
            if bot_changes:
                changed_fields.append("bot_policies")
            for hdr_key in ("x_robots_tag", "content_signal"):
                if prev.get(hdr_key) != rec.get(hdr_key):
                    changed_fields.append(hdr_key)
        for key in ("llms_txt", "tdmrep", "agent_json"):
            aux = rec.get(key) or {}
            prev_st = prev.get(f"{key}_status")
            cur_st = aux.get("status")
            if prev_st is not None and not _clean_aux_status(prev_st):
                continue
            if not _clean_aux_status(cur_st):
                continue
            if bool(prev.get(f"{key}_present")) != bool(aux.get("present")):
                changed_fields.append(f"{key}_presence")
            elif prev.get(f"{key}_sha256") != aux.get("sha256"):
                changed_fields.append(f"{key}_content")
        if changed_fields:
            diffs.append({
                "date": date_str,
                "domain": dom,
                "category": rec["category"],
                "prev_sha256": prev.get("policy_sha256"),
                "new_sha256": rec.get("policy_sha256"),
                "changed_fields": changed_fields,
                "bot_changes": bot_changes,
            })
    return diffs


def _make_direct_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _fetch_url(
    opener: urllib.request.OpenerDirector,
    url: str,
    timeout: int = 10,
    retries: int = 1,
    retry_delay: float = 0.6,
) -> tuple[int | None, str, dict[str, str]]:
    has_proxy = bool(os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY"))
    openers = [opener, _make_direct_opener()] if has_proxy else [opener]
    retryable_http = {429, 500, 502, 503, 504}
    last_http: tuple[int | None, str, dict[str, str]] | None = None
    for attempt in range(max(0, retries) + 1):
        for op in openers:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "SentinelLedger-CrawlAudit/1.0 (+https://github.com/shuteng8787-sudo/sentinelledger)"},
            )
            try:
                with op.open(req, timeout=timeout) as resp:
                    status = getattr(resp, "status", 200)
                    body = resp.read(160_000).decode("utf-8", errors="replace")
                    headers = {k.lower(): v for k, v in resp.headers.items()}
                    return status, body, headers
            except urllib.error.HTTPError as e:
                code = getattr(e, "code", None)
                if code not in retryable_http:
                    return code, "", {}
                last_http = (code, "", {})
            except Exception:
                continue
        if attempt < retries and retry_delay > 0:
            time.sleep(retry_delay * (attempt + 1))
    return last_http if last_http is not None else (None, "", {})


def _is_valid_json(text: str) -> bool:
    t = text.strip()
    if not t.startswith("{") and not t.startswith("["):
        return False
    try:
        json.loads(t)
        return True
    except Exception:
        return False


def _is_valid_llms_txt(status: int | None, body: str, headers: dict[str, str]) -> bool:
    if status != 200:
        return False
    ctype = headers.get("content-type", "").lower()
    if "text/html" in ctype:
        return False
    stripped = body.lstrip().lower()
    if stripped.startswith("<!doctype html") or stripped.startswith("<html"):
        return False
    return len(body.strip()) >= 20


def _parse_tdmrep(text: str) -> tuple[bool, bool]:
    """Validate W3C TDMRep JSON: returns (valid_json, valid_spec)."""
    t = text.strip()
    if not t.startswith("[") and not t.startswith("{"):
        return False, False
    try:
        obj = json.loads(t)
    except Exception:
        return False, False
    if isinstance(obj, list):
        valid_spec = len(obj) > 0 and all(
            isinstance(item, dict) and ("location" in item or "tdm-reservation" in item)
            for item in obj
        )
        return True, valid_spec
    if isinstance(obj, dict):
        return True, ("location" in obj or "tdm-reservation" in obj)
    return True, False


def _is_valid_robots_txt(status: int | None, body: str, headers: dict[str, str]) -> bool:
    if status != 200:
        return False
    ctype = (headers or {}).get("content-type", "").lower()
    if "text/html" in ctype:
        return False
    stripped = (body or "").lstrip().lower()
    if stripped.startswith("<!doctype html") or "<html" in stripped[:300]:
        return False
    return bool((body or "").strip())


def audit_domain(domain: str, category: str, opener: urllib.request.OpenerDirector) -> dict[str, Any]:
    r_status, r_body, r_hdr = _fetch_url(opener, f"https://{domain}/robots.txt", retries=2)
    t_status, t_body, _ = _fetch_url(opener, f"https://{domain}/.well-known/tdmrep.json")
    l_status, l_body, l_hdr = _fetch_url(opener, f"https://{domain}/llms.txt")
    a_status, a_body, _ = _fetch_url(opener, f"https://{domain}/.well-known/agent.json")

    robots_ok = _is_valid_robots_txt(r_status, r_body, r_hdr)
    if r_status is None:
        robots_fetch_state = "unreachable"
    elif robots_ok:
        robots_fetch_state = "ok"
    elif r_status == 200:
        robots_fetch_state = "invalid_response"
    else:
        robots_fetch_state = "http_error"
    bot_policies = parse_robots_txt(r_body) if robots_ok else {b: "unspecified" for b in AI_BOTS}
    tdm_valid_json, tdm_valid_spec = _parse_tdmrep(t_body) if t_status == 200 else (False, False)
    tdm_ok = t_status == 200 and tdm_valid_spec
    llms_ok = _is_valid_llms_txt(l_status, l_body, l_hdr)
    agent_ok = a_status == 200 and _is_valid_json(a_body)
    reachable = any(s is not None for s in (r_status, t_status, l_status, a_status))

    strict_blocks = sum(1 for v in bot_policies.values() if v == "disallow")
    rec: dict[str, Any] = {
        "domain": domain,
        "category": category,
        "reachable": reachable,
        "robots_status": r_status,
        "robots_fetch_state": robots_fetch_state,
        "robots_present": robots_ok,
        "bot_policies": bot_policies,
        "strict_blocks": strict_blocks,
        "x_robots_tag": r_hdr.get("x-robots-tag"),
        "content_signal": r_hdr.get("content-signal"),
        "tdmrep": {
            "status": t_status,
            "valid_json": tdm_valid_json,
            "present": tdm_ok,
            "sha256": hashlib.sha256(t_body.encode("utf-8")).hexdigest()[:16] if tdm_ok else None,
        },
        "llms_txt": {
            "status": l_status,
            "present": llms_ok,
            "bytes": len(l_body.encode("utf-8")) if llms_ok else 0,
            "sha256": hashlib.sha256(l_body.encode("utf-8")).hexdigest()[:16] if llms_ok else None,
        },
        "agent_json": {
            "status": a_status,
            "present": agent_ok,
            "sha256": hashlib.sha256(a_body.encode("utf-8")).hexdigest()[:16] if agent_ok else None,
        },
    }
    rec["policy_sha256"] = compute_policy_hash(rec)
    return rec


def render_html(payload: dict[str, Any]) -> str:
    s = payload["summary"]
    rows = []
    for d in payload["domains"]:
        gpt = html.escape(d["bot_policies"].get("GPTBot", "unspecified"))
        claude = html.escape(d["bot_policies"].get("ClaudeBot", "unspecified"))
        oai_s = html.escape(d["bot_policies"].get("OAI-SearchBot", "unspecified"))
        llms_flag = "YES" if d["llms_txt"]["present"] else "-"
        tdm_flag = "YES" if d["tdmrep"]["present"] else "-"
        agent_flag = "YES" if d["agent_json"]["present"] else "-"
        sha = html.escape(str(d["policy_sha256"])[:10])
        dom = html.escape(d["domain"])
        cat = html.escape(d["category"])
        rows.append(
            f"<tr><td><strong>{dom}</strong></td><td>{cat}</td><td>{gpt}</td><td>{claude}</td><td>{oai_s}</td><td>{llms_flag}</td><td>{tdm_flag}</td><td>{agent_flag}</td><td><code>{sha}</code></td></tr>"
        )
    table_rows = "\n".join(rows)
    gen = html.escape(payload["generated_at"])
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>D1 · CrawlLedger — AI Crawler Consent Archive</title>
<style>
  :root {{ color-scheme:dark; --bg:#0b1018; --card:#121926; --line:#233047; --text:#e6edf7; --muted:#8fa3bf; --accent:#4da3ff; }}
  body {{ margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); }}
  .wrap {{ max-width:1120px; margin:0 auto; padding:28px 18px 56px; }}
  a {{ color:var(--accent); text-decoration:none; }}
  .kpi {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(145px,1fr)); gap:12px; margin:18px 0 22px; }}
  .box {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:12px 14px; }}
  .box small {{ color:var(--muted); display:block; font-size:12px; }}
  .box strong {{ font-size:1.35rem; }}
  .tbl-wrap {{ overflow-x:auto; background:var(--card); border:1px solid var(--line); border-radius:12px; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ padding:9px 10px; border-bottom:1px solid var(--line); text-align:left; white-space:nowrap; }}
  th {{ color:var(--muted); background:#0f1623; }}
  code {{ color:#9bd1ff; }}
</style>
</head>
<body>
<div class="wrap">
  <p><a href="../">← SentinelLedger Home</a></p>
  <h1>D1 · CrawlLedger — AI Crawler Consent &amp; TDM Archive</h1>
  <p style="color:var(--muted)">Daily SHA-256 policy snapshots of <code>/robots.txt</code>, <code>/.well-known/tdmrep.json</code> (EU AI Act Art. 53), <code>/llms.txt</code>, and <code>/.well-known/agent.json</code>. Generated: {gen}</p>
  <p style="background:#13233d;border:1px solid #2b4c7e;padding:11px 14px;border-radius:10px;font-size:13px;margin-bottom:16px;"><strong>Audit your own 1–25 domains live (Free Open-Data Tier):</strong> Check what changed in <code>robots.txt</code>, <code>tdmrep.json</code>, and <code>/llms.txt</code> via API or MCP &rarr; <a href="https://apify.com/veritydata/ai-crawler-consent-radar" target="_blank" rel="noopener"><strong>Open CrawlLedger on Apify Store →</strong></a></p>
  <div class="kpi">
    <div class="box"><small>Domains Scanned</small><strong>{s['domains_scanned']}</strong></div>
    <div class="box"><small>Reachable</small><strong>{s['reachable_count']}</strong></div>
    <div class="box"><small>Strict Blockers (≥1 bot)</small><strong>{s['strict_block_count']}</strong></div>
    <div class="box"><small>llms.txt Present</small><strong>{s['llms_txt_count']}</strong></div>
    <div class="box"><small>tdmrep.json Present</small><strong>{s['tdmrep_count']}</strong></div>
    <div class="box"><small>agent.json Present</small><strong>{s['agent_json_count']}</strong></div>
    <div class="box"><small>Diffs Today</small><strong>{s['diffs_today']}</strong></div>
  </div>
  <div class="tbl-wrap">
    <table>
      <thead><tr><th>Domain</th><th>Category</th><th>GPTBot</th><th>ClaudeBot</th><th>OAI-Search</th><th>llms.txt</th><th>tdmrep</th><th>agent.json</th><th>SHA-256</th></tr></thead>
      <tbody>{table_rows}</tbody>
    </table>
  </div>
</div>
</body>
</html>
"""


def main() -> int:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    PUBLIC_DIR.mkdir(parents=True, exist_ok=True)
    opener = _make_opener()
    now_utc = datetime.now(timezone.utc)
    date_str = shanghai_date_str(now_utc)

    records: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=10) as ex:
        futs = {ex.submit(audit_domain, dom, cat, opener): (dom, cat) for dom, cat in SEED_DOMAINS}
        for fut in as_completed(futs):
            records.append(fut.result())

    records.sort(key=lambda r: (r["category"], r["domain"]))

    prev_history: dict[str, Any] = {}
    if HISTORY_FILE.exists():
        try:
            loaded = json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                prev_history = loaded
        except Exception:
            prev_history = {}

    diffs_today = diff_snapshots(prev_history, records, date_str)
    existing_diffs: list[dict[str, Any]] = []
    if DIFFS_FILE.exists():
        try:
            loaded_d = json.loads(DIFFS_FILE.read_text(encoding="utf-8"))
            if isinstance(loaded_d, list):
                existing_diffs = loaded_d
        except Exception:
            existing_diffs = []
    merged_diffs = (diffs_today + existing_diffs)[:500]
    DIFFS_FILE.write_text(json.dumps(merged_diffs, ensure_ascii=False, indent=2), encoding="utf-8")

    for rec in records:
        if rec.get("reachable"):
            existing = prev_history.get(rec["domain"]) if isinstance(prev_history.get(rec["domain"]), dict) else {}
            cur_robots_ok = rec.get("robots_fetch_state") == "ok"
            keep_prev_robots = (not cur_robots_ok) and bool(existing) and existing.get("robots_fetch_state", "ok") == "ok"
            updated: dict[str, Any] = {
                "last_seen": date_str,
                "policy_sha256": existing.get("policy_sha256") if keep_prev_robots else rec["policy_sha256"],
                "robots_fetch_state": existing.get("robots_fetch_state", "ok") if keep_prev_robots else rec.get("robots_fetch_state"),
                "bot_policies": existing.get("bot_policies") if keep_prev_robots else rec["bot_policies"],
                "x_robots_tag": existing.get("x_robots_tag") if keep_prev_robots else rec.get("x_robots_tag"),
                "content_signal": existing.get("content_signal") if keep_prev_robots else rec.get("content_signal"),
            }
            for key in ("llms_txt", "tdmrep", "agent_json"):
                aux = rec.get(key) or {}
                if _clean_aux_status(aux.get("status")) or not existing:
                    updated[f"{key}_status"] = aux.get("status")
                    updated[f"{key}_present"] = aux.get("present")
                    updated[f"{key}_sha256"] = aux.get("sha256")
                else:
                    updated[f"{key}_status"] = existing.get(f"{key}_status")
                    updated[f"{key}_present"] = existing.get(f"{key}_present")
                    updated[f"{key}_sha256"] = existing.get(f"{key}_sha256")
            prev_history[rec["domain"]] = updated
    HISTORY_FILE.write_text(json.dumps(prev_history, ensure_ascii=False, indent=2), encoding="utf-8")

    summary = {
        "domains_scanned": len(records),
        "reachable_count": sum(1 for r in records if r["reachable"]),
        "strict_block_count": sum(1 for r in records if r["strict_blocks"] > 0),
        "llms_txt_count": sum(1 for r in records if r["llms_txt"]["present"]),
        "tdmrep_count": sum(1 for r in records if r["tdmrep"]["present"]),
        "agent_json_count": sum(1 for r in records if r["agent_json"]["present"]),
        "diffs_today": len(diffs_today),
    }
    payload = {
        "generated_at": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "date_cst": date_str,
        "source_note": "Direct public web endpoints on a self-curated seed list (no non-commercial ranking lists redistributed).",
        "summary": summary,
        "domains": records,
    }
    LATEST_FILE.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    # Zero-cost static Shields.io endpoint JSON badges per tracked domain
    badges_dir = BASE_DIR / "badges"
    badges_dir.mkdir(parents=True, exist_ok=True)
    for r in records:
        slug = r["domain"].replace(".", "-")
        blocked = int(r.get("strict_blocks") or 0)
        color = "red" if blocked >= 5 else ("yellow" if blocked > 0 else "brightgreen")
        badge = {
            "schemaVersion": 1,
            "label": "AI Crawlers",
            "message": f"{len(AI_BOTS) - blocked}/{len(AI_BOTS)} open ({r['domain']})",
            "color": color,
        }
        (badges_dir / f"{slug}.json").write_text(json.dumps(badge, ensure_ascii=False), encoding="utf-8")
    (PUBLIC_DIR / "index.html").write_text(render_html(payload), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
