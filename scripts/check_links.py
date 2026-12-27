#!/usr/bin/env python3
"""Checks that every source link in content/incidents.json still works.
Runs weekly (.github/workflows/linkcheck.yml) and writes content/link_report.json.
The agent then replaces dead links (AGENT.md, 'Dead links'). Nothing on the site changes here."""
import datetime as dt
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import requests

C = Path(__file__).resolve().parent.parent / "content"
# a normal browser signature: several news sites answer robots with a fake 404
UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
      "Accept": "text/html,application/xhtml+xml,*/*;q=0.8", "Accept-Language": "de-CH,de;q=0.9,en;q=0.8"}


def check(url):
    try:
        r = requests.head(url, headers=UA, timeout=20, allow_redirects=True)
        if r.status_code in (403, 404, 405, 410, 429) or r.status_code >= 500:  # many sites answer HEAD wrongly
            r = requests.get(url, headers=UA, timeout=25, allow_redirects=True, stream=True)
        code = r.status_code
    except requests.RequestException as e:
        return "error", type(e).__name__
    if code in (404, 410):
        return "dead", code
    if code in (401, 403, 429):
        return "blocked", code   # site refuses robots; not proof the page is gone
    if code >= 400:
        return "error", code
    return "ok", code


def main():
    items = json.loads((C / "incidents.json").read_text())["items"]
    pairs = [(x["id"], s["url"]) for x in items for s in x.get("sources") or []]
    with ThreadPoolExecutor(8) as ex:
        res = list(ex.map(lambda p: (p, check(p[1])), pairs))
    # a link only counts as dead if it was also dead in the previous check (one-off failures and
    # temporary bot blocks are common); first-time failures are listed as "suspect" and left alone
    prev_f = C / "link_report.json"
    prev = json.loads(prev_f.read_text()) if prev_f.exists() else {}
    seen_before = {d["url"] for d in prev.get("dead", []) + prev.get("suspect", [])}
    bad = [{"id": i, "url": u, "status": c} for (i, u), (k, c) in res if k == "dead"]
    report = {"checked": dt.date.today().isoformat(), "total": len(pairs),
              "dead": [d for d in bad if d["url"] in seen_before],
              "suspect": [d for d in bad if d["url"] not in seen_before],
              "errors": [{"id": i, "url": u, "status": c} for (i, u), (k, c) in res if k == "error"],
              "blocked": len([1 for _, (k, _) in res if k == "blocked"])}
    (C / "link_report.json").write_text(json.dumps(report, indent=1))
    print(f"[links] {len(pairs)} checked · dead {len(report['dead'])} · suspect {len(report['suspect'])} · errors {len(report['errors'])} · blocked {report['blocked']}")


if __name__ == "__main__":
    sys.exit(main())
