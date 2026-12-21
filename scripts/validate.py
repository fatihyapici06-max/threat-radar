#!/usr/bin/env python3
"""Checks content/incidents.json before anything is published.
The site only deploys if this passes, so a bad agent run can never break the live page."""
import json, re, sys
from pathlib import Path

P = Path(__file__).resolve().parent.parent / "content" / "incidents.json"
STATUS = {"confirmed": (80, 100), "reported": (55, 85), "claimed": (25, 60), "unverified": (5, 35), "denied": (0, 30), "resolved": (80, 100)}
TYPES = {"ransomware", "data_breach", "extortion", "intrusion", "disruption", "ddos", "supply_chain",
         "state_sponsored", "phishing_campaign", "fraud", "vulnerability_exploitation", "outage", "other"}
REQ = ["id", "date", "title", "country", "sector", "type", "status", "confidence", "summary", "sources"]

C = P.parent


def check_duplicates(items, errors):
    import datetime as _d, re as _r
    seen = {}
    for x in items:
        if not x.get("org"): continue
        k = _r.sub(r"[^a-z0-9]", "", x["org"].lower())
        for y in seen.get(k, []):
            if abs((_d.date.fromisoformat(x["date"]) - _d.date.fromisoformat(y["date"])).days) <= 14 and x.get("type") == y.get("type"):
                errors.append(f"{x['id']}: possible duplicate of {y['id']} (same organisation, type and within 14 days) – merge them into one entry")
        seen.setdefault(k, []).append(x)

def check_extra():
    """summaries.json, weekly_intro.json, run_log.json – written by the agent, shown on the site or e-mailed."""
    errs = []
    def load(name):
        f = C / name
        if not f.exists():
            return None
        try:
            return json.loads(f.read_text())
        except Exception as e:
            errs.append(f"{name} is not valid JSON: {e}")
            return None
    sm = load("summaries.json")
    for x in (sm or {}).get("items", []):
        k = str(x.get("key", ""))
        if not re.fullmatch(r"(month:\d{4}-\d{2}|country:[a-z]{2}|sector:[a-z0-9-]+|company:[a-z0-9-]+)", k): errs.append(f"summaries: bad key {k}")
        if not 200 <= len(x.get("text", "")) <= 1400: errs.append(f"summaries {k}: text must be 200–1400 characters")
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(x.get("updated", ""))): errs.append(f"summaries {k}: bad updated date")
    wi = load("weekly_intro.json")
    for x in (wi or {}).get("items", []):
        if not re.fullmatch(r"\d{4}-W\d{2}", str(x.get("week", ""))): errs.append(f"weekly_intro: bad week {x.get('week')}")
        if not 80 <= len(x.get("text", "")) <= 700: errs.append(f"weekly_intro {x.get('week')}: text must be 80–700 characters")
    rl = load("run_log.json")
    for r in (rl or {}).get("runs", []):
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}", str(r.get("at", ""))): errs.append(f"run_log: bad 'at' {r.get('at')}")
    return errs


def main():
    errs = []
    try:
        data = json.loads(P.read_text())
    except Exception as e:
        print("incidents.json is not valid JSON:", e); sys.exit(1)
    ids = set()
    for i, x in enumerate(data.get("items", [])):
        tag = x.get("id", f"#{i}")
        for k in REQ:
            if k not in x or x[k] in ("", None, []):
                errs.append(f"{tag}: missing {k}")
        if x.get("id") in ids: errs.append(f"{tag}: duplicate id")
        ids.add(x.get("id"))
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(x.get("date", ""))): errs.append(f"{tag}: bad date")
        if not re.fullmatch(r"[A-Z]{2}", str(x.get("country", ""))): errs.append(f"{tag}: country must be ISO alpha-2")
        if x.get("type") not in TYPES: errs.append(f"{tag}: unknown type {x.get('type')}")
        st = x.get("status")
        if st not in STATUS:
            errs.append(f"{tag}: unknown status {st}")
        else:
            lo, hi = STATUS[st]
            c = x.get("confidence", -1)
            if not (isinstance(c, int) and lo <= c <= hi):
                errs.append(f"{tag}: confidence {c} outside {lo}-{hi} for status {st}")
        srcs = x.get("sources") or []
        for s in srcs:
            if not str(s.get("url", "")).startswith("https://"): errs.append(f"{tag}: source url must be https")
        if st == "confirmed" and len(srcs) < 1: errs.append(f"{tag}: confirmed needs a source")
        if len(x.get("summary", "")) > 900: errs.append(f"{tag}: summary too long (copyright/readability)")
        if x.get("hibp") and not re.fullmatch(r"[A-Za-z0-9]{2,60}", str(x["hibp"])): errs.append(f"{tag}: hibp must be the breach Name from haveibeenpwned.com/breach/<Name>")
        pl = x.get("place")
        if pl is not None and not (isinstance(pl, dict) and pl.get("name") and isinstance(pl.get("lat"), (int, float)) and isinstance(pl.get("lon"), (int, float)) and -90 <= pl["lat"] <= 90 and -180 <= pl["lon"] <= 180):
            errs.append(f"{tag}: place needs name, lat and lon (AGENT.md section 4)")
        if x.get("country") in ("CH", "DE", "AT", "LI") and not pl:
            errs.append(f"{tag}: Swiss/German/Austrian incidents need 'place' (town + coordinates) for the map")
        for h in x.get("history") or []:
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(h.get("date", ""))) or not h.get("change"): errs.append(f"{tag}: history entries need date and change")
            if h.get("source") and not str(h["source"]).startswith("https://"): errs.append(f"{tag}: history source must be https")
    errs += check_extra()
    check_duplicates(data.get("items", []), errs)
    if errs:
        print("\n".join(errs)); sys.exit(1)
    # Warnings: allowed, but the agent should fix them on its next update pass (AGENT.md section 2).
    items = data.get("items", [])
    weak = [x["id"] for x in items if x.get("status") in ("claimed", "unverified") and len(x.get("sources") or []) < 2]
    thin = [x["id"] for x in items if x.get("status") == "confirmed" and len(x.get("sources") or []) < 2]
    named = [x["id"] for x in items if x.get("status") in ("claimed", "unverified") and x.get("org") and len(x.get("sources") or []) < 2]
    if named:
        print("ERROR: these claimed/unverified incidents name an organisation with only one source. "
              "Remove 'org' and anonymise title and summary (AGENT.md section 0): " + ", ".join(named))
        sys.exit(1)
    if weak:
        print(f"NOTE: {len(weak)} claimed/unverified incidents rely on one source (kept out of search engines until a second source is added): " + ", ".join(weak))
    if thin:
        print(f"NOTE: {len(thin)} confirmed incidents have only one source; add the organisation's own statement when rechecking.")
    print(f"OK: {len(ids)} incidents")

if __name__ == "__main__":
    main()
