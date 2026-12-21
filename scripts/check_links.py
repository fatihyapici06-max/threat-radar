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
UA = {"User-Agent": "Mozilla/5.0 (compatible; ThreatRadarLinkCheck/1.0; +https://github.com)"}


def check(url):
    try:
        r = requests.head(url, headers=UA, timeout=20, allow_redirects=True)
        if r.status_code in (403, 405, 429) or r.status_code >= 500:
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
    report = {"checked": dt.date.today().isoformat(), "total": len(pairs),
              "dead": [{"id": i, "url": u, "status": c} for (i, u), (k, c) in res if k == "dead"],
              "errors": [{"id": i, "url": u, "status": c} for (i, u), (k, c) in res if k == "error"],
              "blocked": len([1 for _, (k, _) in res if k == "blocked"])}
    (C / "link_report.json").write_text(json.dumps(report, indent=1))
    print(f"[links] {len(pairs)} checked · dead {len(report['dead'])} · errors {len(report['errors'])} · blocked {report['blocked']}")


if __name__ == "__main__":
    sys.exit(main())
