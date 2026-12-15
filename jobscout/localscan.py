"""Scan a few boards from your own PC and add them to the morning report.

Some large Workday employers return nothing to the daily GitHub scan (they seem to turn away cloud
servers) but answer a home connection fine. List them under [local_scan] in config.toml as
"workday:tenant/site" (as in registry/companies.json). Only titles that pass your role filters get
their details fetched, so this takes a minute or two, not the hours a full scan would.
"""

import time
from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta
from pathlib import Path

from .cache import DetailCache
from .core import classify_location
from .discover import load_registry
from .publish import work_label
from .sources import ADAPTERS

ROOT = Path(__file__).resolve().parent.parent
CACHE = ROOT / "state" / "local_details.sqlite"


def scan(cfg, title_ok, skip_keys=(), failed=None):
    """Return matching jobs. Boards that couldn't be read are added to the `failed` set as "ats:slug"."""
    boards = cfg.get("local_scan", {}).get("boards", [])
    if not boards:
        return []
    reg = {f'{c["ats"]}:{c["slug"]}': c for c in load_registry()["companies"]}
    companies = [reg[b] for b in boards if b in reg]
    for b in boards:
        if b not in reg:
            print(f"  local scan: {b} isn't in registry/companies.json, skipped")
    max_age = cfg["output"]["max_age_days"]
    cutoff = (date.today() - timedelta(days=max_age)).isoformat()
    cache = DetailCache(CACHE, keep_days=max_age + 7)
    ctx = {"max_age_days": max_age, "workday_max_jobs": 2000, "board_budget_s": 240,
           "detail_cache": cache, "title_ok": title_ok}
    started = time.time()

    def one(c):
        out = []
        try:
            for job in ADAPTERS[c["ats"]](c, ctx):
                is_us, remote = classify_location(job["locations"], job["remote_flag"])
                if not is_us or not title_ok(job["title"]) or (job["posted"] or "") < cutoff or job["key"] in skip_keys:
                    continue
                out.append({"key": job["key"], "id": job["id"], "company": c["name"], "ats": c["ats"],
                            "slug": c["slug"], "desc_file": None, "title": job["title"],
                            "location": "; ".join(job["locations"][:5])[:160], "remote": remote,
                            "work": work_label(job["workplace"], remote),
                            "salary_min": job["salary_min"], "salary_max": job["salary_max"],
                            "posted": job["posted"], "seen": date.today().isoformat(), "url": job["url"],
                            "apply_url": job["apply_url"] or job["url"], "description": job["description"]})
        except Exception as e:
            print(f"  local scan: {c['name']} failed ({e})")
            if failed is not None:
                failed.add(f'{c["ats"]}:{c["slug"]}')
        return out

    try:
        with ThreadPoolExecutor(6) as pool:
            jobs = [j for group in pool.map(one, companies) for j in group]
    finally:
        cache.close()
    print(f"Local scan: {len(companies)} boards, {len(jobs)} matching titles, {time.time() - started:.0f}s")
    return jobs
