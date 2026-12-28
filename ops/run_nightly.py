"""SentinelLedger (04 · #11–#13) Nightly Pipeline Orchestrator (01:00-03:15 hard-stop)."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

OPS_DIR = Path(__file__).resolve().parent
ROOT_DIR = OPS_DIR.parent
CONFIG_FILE = OPS_DIR / "config.json"
ENV_FILE = ROOT_DIR / ".env"
REPORTS_DIR = ROOT_DIR / "reports"
NIGHTLY_DIR = REPORTS_DIR / "nightly"
METRICS_FILE = REPORTS_DIR / "metrics.jsonl"


def _load_proxy_env() -> dict[str, str]:
    env = dict(os.environ)
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            key = k.strip()
            if key in ("HTTP_PROXY", "HTTPS_PROXY") and key not in env:
                env[key] = v.strip().strip('"').strip("'")
    return env


def _hm(s: str) -> int:
    h, m = s.split(":", 1)
    return int(h) * 60 + int(m)


sys.path.insert(0, str(ROOT_DIR.parent / "ops"))
import pipeline_guard as pg  # noqa: E402


def check_deadline(start_mono: float, cfg: dict[str, Any], enforce_window: bool, now_dt: datetime | None = None) -> str | None:
    reason, _ = pg.check_deadline_remaining(start_mono, cfg, enforce_window, now_dt=now_dt)
    return reason


def run_step(name: str, cmd: list[str], timeout_sec: int, max_retries: int, cwd: Path, env: dict[str, str]) -> dict[str, Any]:
    t0 = time.monotonic()
    last = None
    attempts = 0
    for attempt in range(max_retries + 1):
        attempts = attempt + 1
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(cwd),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_sec,
            )
            last = proc
            if proc.returncode == 0:
                return {"name": name, "ok": True, "attempts": attempts, "duration_sec": round(time.monotonic() - t0, 2), "stdout": proc.stdout.strip(), "stderr": proc.stderr.strip()}
        except subprocess.TimeoutExpired:
            return {"name": name, "ok": False, "attempts": attempts, "duration_sec": round(time.monotonic() - t0, 2), "stdout": "", "stderr": f"Timeout after {timeout_sec}s"}
        if attempt < max_retries:
            time.sleep(2)
    return {"name": name, "ok": False, "attempts": attempts, "duration_sec": round(time.monotonic() - t0, 2), "stdout": (last.stdout or "").strip() if last else "", "stderr": (last.stderr or "").strip() if last else ""}


def _parse_json(text: str) -> dict[str, Any]:
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--enforce-window", action="store_true")
    args = parser.parse_args()

    NIGHTLY_DIR.mkdir(parents=True, exist_ok=True)
    cfg = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
    limits = cfg.get("limits", {})
    timeouts = limits.get("step_timeouts_seconds", {})
    max_retries = int(limits.get("max_retries", 2))
    py = sys.executable
    step_env = _load_proxy_env()

    plan = [
        ("d1_collect", [py, str(ROOT_DIR / "d1-crawl-ledger" / "collector.py")], ROOT_DIR / "d1-crawl-ledger", max_retries),
        ("d1_test", [py, "-m", "unittest", "discover", "-s", str(ROOT_DIR / "d1-crawl-ledger" / "tests"), "-v"], ROOT_DIR, 0),
        ("d2_collect", [py, str(ROOT_DIR / "d2-exploit-pulse" / "collector.py")], ROOT_DIR / "d2-exploit-pulse", max_retries),
        ("d2_test", [py, "-m", "unittest", "discover", "-s", str(ROOT_DIR / "d2-exploit-pulse" / "tests"), "-v"], ROOT_DIR, 0),
        ("d3_collect", [py, str(ROOT_DIR / "d3-reg-diff" / "collector.py")], ROOT_DIR / "d3-reg-diff", max_retries),
        ("d3_test", [py, "-m", "unittest", "discover", "-s", str(ROOT_DIR / "d3-reg-diff" / "tests"), "-v"], ROOT_DIR, 0),
        ("edge_worker_test", ["node", "--test", str(ROOT_DIR / "edge-worker" / "test" / "worker.test.js")], ROOT_DIR / "edge-worker", 0),
        ("build_site", [py, str(ROOT_DIR / "ops" / "build_site.py")], ROOT_DIR, 0),
        ("publish_if_enabled", [py, str(ROOT_DIR / "ops" / "publish.py")], ROOT_DIR, 0),
    ]

    t_start = time.monotonic()
    started_at = pg.now_shanghai().strftime("%Y-%m-%d %H:%M:%S")
    date_str = pg.now_shanghai().strftime("%Y-%m-%d")

    run_mode = pg.compute_run_mode(args.enforce_window)
    results, stop_reason, batch_id = pg.execute_gated_plan(
        plan, timeouts, cfg, args.enforce_window, step_env, repo_root=ROOT_DIR
    )
    publish_state = pg.extract_publish_state(results)

    finished_at = pg.now_shanghai().strftime("%Y-%m-%d %H:%M:%S")
    total_sec = round(time.monotonic() - t_start, 2)
    d1 = _parse_json(next((r["stdout"] for r in results if r["name"] == "d1_collect" and r.get("ok")), ""))
    d2 = _parse_json(next((r["stdout"] for r in results if r["name"] == "d2_collect" and r.get("ok")), ""))
    d3 = _parse_json(next((r["stdout"] for r in results if r["name"] == "d3_collect" and r.get("ok")), ""))

    all_ok = (stop_reason is None) and all(r.get("ok") for r in results)
    status = stop_reason if stop_reason else ("OK" if all_ok else "PARTIAL_OR_FAILED")
    row = {
        "date": date_str,
        "batch_id": batch_id,
        "run_mode": run_mode,
        "publish_state": publish_state,
        "started_at": started_at,
        "finished_at": finished_at,
        "duration_sec": total_sec,
        "status": status,
        "steps_ok": sum(1 for r in results if r.get("ok")),
        "steps_total": len(results),
        "d1_domains": d1.get("domains_scanned", 0),
        "d1_reachable": d1.get("reachable_count", 0),
        "d1_llms_txt": d1.get("llms_txt_count", 0),
        "d1_tdmrep": d1.get("tdmrep_count", 0),
        "d1_diffs": d1.get("diffs_today", 0),
        "d2_packages": d2.get("packages_monitored", 0),
        "d2_cves": d2.get("unique_cves", 0),
        "d2_kev_hits": d2.get("kev_hits", 0),
        "d2_high_epss": d2.get("high_epss_count", 0),
        "d2_spikes": d2.get("velocity_spikes", 0),
        "d3_docs": d3.get("documents_tracked", 0),
        "d3_open_comments": d3.get("open_comments_count", 0),
        "d3_urgent_30d": d3.get("urgent_deadlines_30d", 0),
        "d3_diffs": d3.get("diffs_today", 0),
    }
    with METRICS_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")

    lines = [
        f"# SentinelLedger（04 · #11–#13）夜间运行日报（{date_str}）",
        "",
        f"- **运行状态**：`{status}`（耗时 `{total_sec}s`，`{row['steps_ok']} / {row['steps_total']}` PASS）",
        f"- **时间红线**：`enforce_window={args.enforce_window}`（`01:00` 启动 / `03:15` 硬停线）",
        "",
        "## 三路径核心指标",
        "",
        f"- **D1（CrawlLedger 抓取授权存证）**：扫描 **{row['d1_domains']}** 域｜可达 `{row['d1_reachable']}`｜`llms.txt`: `{row['d1_llms_txt']}`｜`tdmrep.json`: `{row['d1_tdmrep']}`｜今日差分 `{row['d1_diffs']}`",
        f"- **D2（ExploitPulse 漏洞加速度）**：监控 **{row['d2_packages']}** 个 AI 核心包｜独立 CVE `{row['d2_cves']}`｜CISA KEV 命中 `{row['d2_kev_hits']}`｜高 EPSS `{row['d2_high_epss']}`｜异动飙升 `{row['d2_spikes']}`",
        f"- **D3（RegDiff 联邦 AI 法规雷达）**：收录 **{row['d3_docs']}** 篇｜开放评议 `{row['d3_open_comments']}`｜30 天内紧急节点 `{row['d3_urgent_30d']}`｜今日差分 `{row['d3_diffs']}`",
        "",
        "| 步骤 | 结果 | 重试 | 耗时(s) | 备注 |",
        "| :--- | :---: | :---: | :---: | :--- |",
    ]
    for r in results:
        if r.get("skipped"):
            lines.append(f"| `{r['name']}` | SKIPPED | 0 | 0 | `{r.get('reason')}` |")
        else:
            note = (r.get("stderr") or "").splitlines()[-1][:80] if not r.get("ok") else "ok"
            lines.append(f"| `{r['name']}` | {'PASS' if r.get('ok') else 'FAIL'} | {r.get('attempts')} | {r.get('duration_sec')} | {note} |")

    report_path = NIGHTLY_DIR / f"{date_str}.md"
    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({**row, "report_path": str(report_path)}, ensure_ascii=False, indent=2))
    return 0 if (all_ok or stop_reason is not None) else 1


if __name__ == "__main__":
    raise SystemExit(main())
