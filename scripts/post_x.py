#!/usr/bin/env python3
"""
Posts one short summary on X after a run that added new incidents or scam warnings.

* One post per run, German, without a link (posts with links cost much more on the X API).
  Readers find the site through the link in the profile.
* Swiss cases first, then Germany, Austria and Liechtenstein, then the rest.
* The first run only records what already exists, so nothing old gets posted.
* content/x_state.json remembers what was already posted.

Needs the GitHub secrets X_API_KEY, X_API_SECRET, X_ACCESS_TOKEN, X_ACCESS_SECRET.
Without them the script does nothing. Set "x_posting": false in scripts/config.json to pause.
"""
import base64
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import time
from pathlib import Path
from urllib.parse import quote

import requests

ROOT = Path(__file__).resolve().parent.parent
CONTENT = ROOT / "content"
STATE = CONTENT / "x_state.json"
CFG = json.loads((ROOT / "scripts" / "config.json").read_text())
API = "https://api.x.com/2/tweets"
MAX_LINES = 5
LIMIT = 280

sys.path.insert(0, str(ROOT / "scripts"))
from i18n import T  # noqa: E402

TYPE_DE = T["de"]["type"]
DE_MEM = json.loads((CONTENT / "translations" / "de.json").read_text())
ORDER = {"CH": 0, "LI": 1, "DE": 2, "AT": 2}


def flag(cc):
    cc = (cc[0] if isinstance(cc, list) else cc or "").upper()
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc) if re.fullmatch(r"[A-Z]{2}", cc) else ""


def no_links(t):
    """X turns 'booking.com' into a link, which makes the post a (more expensive) link post."""
    return re.sub(r"(?i)\b([\w-]+)\.(com|ch|de|at|li|net|org|io|ai|eu|co|app|shop)\b", r"\1", t)


def weight(t):
    """X counts most emoji and wide characters twice."""
    return sum(2 if ord(c) > 0x10FF else 1 for c in t)


def line_incident(x):
    who = x.get("org") or ""
    what = TYPE_DE.get(x.get("type"), "")
    if not who:  # anonymised claim: use the German title
        return f"• {flag(x.get('country'))} {DE_MEM.get(x['title'], x['title'])}"
    return f"• {flag(x.get('country'))} {who} – {what}" if what else f"• {flag(x.get('country'))} {who}"


def line_scam(w):
    return f"• ⚠️ Warnung: {DE_MEM.get(w['title'], w['title'])}"


def compose(incs, scams):
    incs = sorted(incs, key=lambda x: x["date"], reverse=True)  # newest first …
    incs = sorted(incs, key=lambda x: ORDER.get((x["country"][0] if isinstance(x["country"], list) else x["country"]), 3))  # … Swiss first
    lines = [line_incident(x) for x in incs] + [line_scam(w) for w in scams]
    lines = [no_links(re.sub(r"\s+", " ", l).strip()) for l in lines]
    n = len(incs)
    head = f"Neu bei Cyber Warning: {n} {'Vorfall' if n == 1 else 'Vorfälle'}" if n else "Neu bei Cyber Warning"
    if scams:
        head += f" und {len(scams)} {'Betrugswarnung' if len(scams) == 1 else 'Betrugswarnungen'}"
    tail = "Was passiert ist und was zu tun ist: Link im Profil"
    for k in range(min(MAX_LINES, len(lines)), 0, -1):
        rest = len(lines) - k
        body = lines[:k] + ([f"… und {rest} weitere"] if rest else [])
        text = head + "\n\n" + "\n".join(body) + "\n\n" + tail
        if weight(text) <= LIMIT:
            return text
    return head + "\n\n" + tail


def oauth_header(method, url):
    ck, cs = os.environ["X_API_KEY"], os.environ["X_API_SECRET"]
    tk, ts = os.environ["X_ACCESS_TOKEN"], os.environ["X_ACCESS_SECRET"]
    q = lambda s: quote(str(s), safe="")
    p = {"oauth_consumer_key": ck, "oauth_nonce": secrets.token_hex(16), "oauth_signature_method": "HMAC-SHA1",
         "oauth_timestamp": str(int(time.time())), "oauth_token": tk, "oauth_version": "1.0"}
    base = "&".join([method, q(url), q("&".join(f"{q(k)}={q(v)}" for k, v in sorted(p.items())))])
    p["oauth_signature"] = base64.b64encode(hmac.new(f"{q(cs)}&{q(ts)}".encode(), base.encode(), hashlib.sha1).digest()).decode()
    return "OAuth " + ", ".join(f'{k}="{q(v)}"' for k, v in sorted(p.items()))


def main():
    if CFG.get("x_posting") is False:
        print("[x] paused in config.json")
        return
    if not all(os.environ.get(k) for k in ("X_API_KEY", "X_API_SECRET", "X_ACCESS_TOKEN", "X_ACCESS_SECRET")):
        print("[x] no X keys set – skipping")
        return
    incs = json.loads((CONTENT / "incidents.json").read_text())["items"]
    scams = json.loads((CONTENT / "scams.json").read_text())["items"]
    first = not STATE.exists()
    st = json.loads(STATE.read_text()) if not first else {"incidents": [], "scams": []}
    seen_i, seen_s = set(st["incidents"]), set(st["scams"])
    new_i = [x for x in incs if x["id"] not in seen_i]
    new_s = [w for w in scams if w["id"] not in seen_s]
    if first:
        print(f"[x] first run: recording {len(incs)} incidents and {len(scams)} warnings, posting nothing")
    elif not new_i and not new_s:
        print("[x] nothing new")
        return
    else:
        text = compose(new_i, new_s)
        print("[x] posting:\n" + text)
        r = requests.post(API, json={"text": text}, headers={"Authorization": oauth_header("POST", API)}, timeout=30)
        if r.status_code >= 300:
            print(f"[x] failed {r.status_code}: {r.text[:300]}")
            sys.exit(0)  # don't break the workflow; try again next run
        st["last_post"] = {"at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "id": r.json().get("data", {}).get("id")}
    st["incidents"] = sorted(seen_i | {x["id"] for x in incs})
    st["scams"] = sorted(seen_s | {w["id"] for w in scams})
    STATE.write_text(json.dumps(st, indent=0) + "\n")


if __name__ == "__main__":
    main()
