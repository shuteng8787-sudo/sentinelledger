"""SentinelLedger (04 · #11–#13) Weekly Audit."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

SHANGHAI_TZ = timezone(timedelta(hours=8), name="Asia/Shanghai")

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT_DIR = Path(__file__).resolve().parent.parent
WEEKLY_DIR = ROOT_DIR / "reports" / "weekly"
METRICS_FILE = ROOT_DIR / "reports" / "metrics.jsonl"


def main() -> int:
    WEEKLY_DIR.mkdir(parents=True, exist_ok=True)
    rows = []
    if METRICS_FILE.exists():
        for line in METRICS_FILE.read_text(encoding="utf-8").splitlines():
            if line.strip():
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    recent = rows[-7:]
    latest = recent[-1] if recent else {}
    ok_runs = sum(1 for r in recent if r.get("status") == "OK")
    now = datetime.now(SHANGHAI_TZ)
    y, w, _ = now.isocalendar()
    week_id = f"{y}-W{w:02d}"

    lines = [
        f"# SentinelLedger（04 · #11–#13）周度复盘（{week_id}）",
        "",
        f"- **近 7 次运行**：正常完成 **{ok_runs} / {len(recent)}**｜累计记录 `{len(rows)}` 次",
        f"- **D1 CrawlLedger**：`{latest.get('d1_domains', 0)}` 域（可达 `{latest.get('d1_reachable', 0)}`，`llms.txt`: `{latest.get('d1_llms_txt', 0)}`，`tdmrep.json`: `{latest.get('d1_tdmrep', 0)}`）",
        f"- **D2 ExploitPulse**：`{latest.get('d2_packages', 0)}` 包｜独立 CVE `{latest.get('d2_cves', 0)}`｜KEV `{latest.get('d2_kev_hits', 0)}`｜飙升 `{latest.get('d2_spikes', 0)}`",
        f"- **D3 RegDiff**：`{latest.get('d3_docs', 0)}` 篇法规｜开放评议 `{latest.get('d3_open_comments', 0)}`｜30天紧急 `{latest.get('d3_urgent_30d', 0)}`",
        "",
        "> 合宪说明：当前维持零本金免费公开积累不可倒推历史差分；未达 G2 门禁且未获董事长批准前，绝不开启收费或催办 KYC。",
    ]
    out = WEEKLY_DIR / f"{week_id}.md"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({"ok": True, "week": week_id, "report_path": str(out)}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
