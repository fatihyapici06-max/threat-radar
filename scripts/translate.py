#!/usr/bin/env python3
"""
Machine-translates incident and scam texts into DE/FR/IT/ES before the site is built.

Every text is translated once and stored in content/translations/<lang>.json
(a translation memory), so later runs only pay for new or changed text.

Provider (set ONE as a GitHub secret; both have a free monthly allowance):
  DEEPL_API_KEY             DeepL API Free/Pro key (free keys end in ':fx')
  GOOGLE_TRANSLATE_API_KEY  Google Cloud Translation (Basic, v2) API key
Without a key this script does nothing and the site shows untranslated incidents in English.

Budget: scripts/config.json -> translate_max_chars_per_run caps each run so a big
backfill is spread over several runs instead of exceeding the free allowance.
"""
import json
import os
import sys
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
CONTENT = ROOT / "content"
TR = CONTENT / "translations"
CFG = json.loads((ROOT / "scripts" / "config.json").read_text())
LANGS = ["de", "fr", "it", "es"]
FIELDS = ["title", "summary", "status_note", "advice", "data_types", "channel", "looks_like", "do", "basis"]
LIMIT = int(CFG.get("translate_max_chars_per_run", 120000))


def texts():
    seen, out = set(), []
    for name in ("incidents", "scams"):
        p = CONTENT / f"{name}.json"
        if not p.exists():
            continue
        # newest first, so fresh incidents are translated before the backfill
        for x in sorted(json.loads(p.read_text())["items"], key=lambda i: i["date"], reverse=True):
            for f in FIELDS:
                v = x.get(f)
                for t in (v if isinstance(v, list) else [v]):
                    if isinstance(t, str) and t.strip() and t not in seen:
                        seen.add(t)
                        out.append(t)
    # incident timelines, page summaries and weekly introductions
    def add(t):
        if isinstance(t, str) and t.strip() and t not in seen:
            seen.add(t)
            out.append(t)
    ip = CONTENT / "incidents.json"
    if ip.exists():
        for x in sorted(json.loads(ip.read_text())["items"], key=lambda i: i["date"], reverse=True):
            for h in x.get("history") or []:
                add(h.get("change"))
    for name, field in (("summaries.json", "text"), ("weekly_intro.json", "text")):
        f = CONTENT / name
        if f.exists():
            for x in json.loads(f.read_text()).get("items", []):
                add(x.get(field))
    gp = CONTENT / "guides.json"
    if gp.exists():
        for g in json.loads(gp.read_text())["items"]:
            for t in [g["title"], g["description"]] + [sec["h"] for sec in g["sections"]] + [t for sec in g["sections"] for t in sec.get("p", []) + sec.get("list", [])]:
                if t not in seen:
                    seen.add(t)
                    out.append(t)
    return out


def deepl(batch, lang, key):
    host = "api-free.deepl.com" if key.endswith(":fx") else "api.deepl.com"
    r = requests.post(f"https://{host}/v2/translate", headers={"Authorization": f"DeepL-Auth-Key {key}"},
                      json={"text": batch, "source_lang": "EN", "target_lang": lang.upper(), "preserve_formatting": True}, timeout=60)
    r.raise_for_status()
    return [t["text"] for t in r.json()["translations"]]


def google(batch, lang, key):
    r = requests.post("https://translation.googleapis.com/language/translate/v2", params={"key": key},
                      json={"q": batch, "source": "en", "target": lang, "format": "text"}, timeout=60)
    r.raise_for_status()
    return [t["translatedText"] for t in r.json()["data"]["translations"]]


def main():
    key_d, key_g = os.environ.get("DEEPL_API_KEY"), os.environ.get("GOOGLE_TRANSLATE_API_KEY")
    if not (key_d or key_g):
        print("[translate] no API key set – skipping (incidents stay in English)")
        return
    fn, key = (deepl, key_d) if key_d else (google, key_g)
    src = texts()
    budget = LIMIT
    for lang in LANGS:
        path = TR / f"{lang}.json"
        mem = json.loads(path.read_text()) if path.exists() else {}
        todo = [t for t in src if t not in mem]
        done = 0
        while todo and budget > 0:
            batch, size = [], 0
            while todo and len(batch) < 40 and size + len(todo[0]) <= min(budget, 20000):
                t = todo.pop(0)
                batch.append(t)
                size += len(t)
            if not batch:
                break
            try:
                for a, b in zip(batch, fn(batch, lang, key)):
                    mem[a] = b
            except Exception as e:
                print(f"[translate] {lang}: provider error, stopping this language: {e}", file=sys.stderr)
                break
            budget -= size
            done += len(batch)
        path.write_text(json.dumps(mem, ensure_ascii=False, indent=1, sort_keys=True))
        print(f"[translate] {lang}: +{done} texts, {len(todo)} waiting for next run")
    print(f"[translate] characters used this run: {LIMIT - budget}")


if __name__ == "__main__":
    main()
