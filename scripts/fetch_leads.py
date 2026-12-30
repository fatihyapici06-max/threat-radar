#!/usr/bin/env python3
"""
Reads news feeds every 30 minutes and keeps headlines that look like cyber incidents in
content/leads.json. The research agent works through these "leads" first on each run
(see AGENT.md) and records what it handled in content/leads_done.json.

The agent itself never opens web pages; this script runs on GitHub, so no approval
requests reach the owner's phone. Headlines only – no article text is stored.
"""
import datetime as dt
import email.utils
import hashlib
import html
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import quote_plus

import requests

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "content" / "leads.json"
KEEP_DAYS = 7
MAX_ITEMS = 400
UA = {"User-Agent": "Mozilla/5.0 (compatible; CyberWarningLeads/1.0; +https://cyber-warning.ch)"}


def gnews(q, hl, gl, ceid):
    return f"https://news.google.com/rss/search?q={quote_plus(q + ' when:2d')}&hl={hl}&gl={gl}&ceid={ceid}"


# Google News searches cover almost every Swiss, German and Austrian outlet; a few direct
# feeds add the specialist press.
FEEDS = {
    "Google News CH (de)": gnews("Cyberangriff OR Hackerangriff OR Datenleck OR Datendiebstahl OR Ransomware OR gehackt", "de-CH", "CH", "CH:de"),
    "Google News CH (fr)": gnews("cyberattaque OR piratage OR \"fuite de données\" OR rançongiciel OR piraté", "fr-CH", "CH", "CH:fr"),
    "Google News CH (it)": gnews("attacco informatico OR hacker OR \"fuga di dati\" OR ransomware", "it-CH", "CH", "CH:it"),
    "Google News DE": gnews("Cyberangriff OR Hackerangriff OR Datenleck OR Ransomware", "de", "DE", "DE:de"),
    "Google News AT": gnews("Cyberangriff OR Hackerangriff OR Datenleck OR Ransomware", "de-AT", "AT", "AT:de"),
    "Google News world (en)": gnews("\"data breach\" OR hacked OR ransomware OR cyberattack", "en", "US", "US:en"),
    "heise Security": "https://www.heise.de/security/rss/news-atom.xml",
    "Golem Security": "https://rss.golem.de/rss.php?ms=security&feed=RSS2.0",
    "derStandard Web": "https://www.derstandard.at/rss/web",
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
}

KEYWORDS = re.compile(
    r"cyber|hack|daten(leck|diebstahl|abfluss|panne)|ransomware|erpress|phishing|betrug|datenschutzvorfall|"
    r"it-?(angriff|ausfall|sicherheitsvorfall|vorfall)|sicherheitsvorfall|sicherheitslücke|leak|gestohlen|"
    r"piratage|pirat|fuite de données|rançon|attacco|fuga di dati|breach|stolen|outage|ddos|malware",
    re.I)


def parse_date(s):
    if not s:
        return None
    try:
        return email.utils.parsedate_to_datetime(s).astimezone(dt.timezone.utc)
    except Exception:
        try:
            return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(dt.timezone.utc)
        except Exception:
            return None


def items_of(xml_text):
    root = ET.fromstring(xml_text)
    ns = {"a": "http://www.w3.org/2005/Atom"}
    for it in root.iter("item"):
        src = it.find("source")
        yield {"title": it.findtext("title") or "", "link": it.findtext("link") or "",
               "date": it.findtext("pubDate") or "", "outlet": (src.text if src is not None else "")}
    for it in root.findall("a:entry", ns):
        link = it.find("a:link", ns)
        yield {"title": it.findtext("a:title", default="", namespaces=ns), "link": link.get("href") if link is not None else "",
               "date": it.findtext("a:updated", default="", namespaces=ns) or it.findtext("a:published", default="", namespaces=ns), "outlet": ""}


def norm(t):
    return re.sub(r"[^a-z0-9äöüéèàç]+", " ", t.lower()).strip()


def main():
    now = dt.datetime.now(dt.timezone.utc)
    old = json.loads(OUT.read_text()) if OUT.exists() else {"items": []}
    items = {x["id"]: x for x in old.get("items", [])}
    seen_titles = {norm(x["title"]) for x in items.values()}
    report = {}
    for feed, url in FEEDS.items():
        try:
            r = requests.get(url, headers=UA, timeout=25)
            r.raise_for_status()
            n = 0
            for it in items_of(r.content):
                title = html.unescape(re.sub(r"\s+", " ", it["title"])).strip()
                outlet = it["outlet"] or feed
                # Google News titles end with " - Outlet"
                if it["outlet"] and title.endswith(" - " + it["outlet"]):
                    title = title[: -len(" - " + it["outlet"])]
                if not title or not KEYWORDS.search(title):
                    continue
                when = parse_date(it["date"]) or now
                if when < now - dt.timedelta(days=KEEP_DAYS):
                    continue
                key = norm(title)
                if key in seen_titles:
                    continue
                seen_titles.add(key)
                lid = hashlib.sha1(key.encode()).hexdigest()[:12]
                items[lid] = {"id": lid, "title": title, "outlet": outlet, "feed": feed,
                              "published": when.isoformat(timespec="minutes"), "found": now.isoformat(timespec="minutes"),
                              "link": it["link"]}
                n += 1
            report[feed] = n
        except Exception as ex:  # one broken feed must not stop the others
            report[feed] = f"error: {str(ex)[:80]}"
    keep = [x for x in items.values() if parse_date(x["published"]) and parse_date(x["published"]) >= now - dt.timedelta(days=KEEP_DAYS)]
    keep.sort(key=lambda x: x["published"], reverse=True)
    OUT.write_text(json.dumps({"updated": now.isoformat(timespec="minutes"), "feeds": report, "items": keep[:MAX_ITEMS]},
                              ensure_ascii=False, indent=1) + "\n")
    print(json.dumps(report, ensure_ascii=False, indent=1))
    print(f"[leads] {len(keep[:MAX_ITEMS])} leads kept")
    if all(isinstance(v, str) for v in report.values()):
        sys.exit("[leads] every feed failed")


if __name__ == "__main__":
    main()
