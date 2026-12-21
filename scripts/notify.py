#!/usr/bin/env python3
"""
Sends company alerts and the weekly briefing through Buttondown.

Subscribers sign up on /alerts.html. Their choices become Buttondown tags:
  company-<name>   alerts for that company
  major            alerts for every breach with 1 million+ people
  weekly           the weekly briefing
  lang-<xx>        their language (de, en, fr, it)

Safety:
  * The first run only records existing incidents – nobody gets emails about old news.
  * scripts/config.json -> "email_mode": "draft" (default) creates drafts you can check in
    Buttondown before anything goes out. Set it to "send" once you're happy.

Needs the GitHub secret BUTTONDOWN_API_KEY. Without it the script does nothing.
"""
import datetime as dt
import json
import os
import re
import sys
import unicodedata
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
CONTENT = ROOT / "content"
STATE = CONTENT / "notify_state.json"
CFG = json.loads((ROOT / "scripts" / "config.json").read_text())
BASE = CFG["site_url"].rstrip("/")
BRAND = CFG.get("brand", "Cyber Warning")
MODE = CFG.get("email_mode", "draft")
API = "https://api.buttondown.com/v1/emails"
LANGS = ["de", "en", "fr", "it"]


def lroot(lang):
    """URL folder of an edition: German is the site root, the others have their own folder."""
    return "" if lang == "de" else f"{lang}/"
MAJOR = 1_000_000
sys.path.insert(0, str(Path(__file__).resolve().parent))
from i18n import T  # noqa: E402

slug = lambda s: re.sub(r"[^a-z0-9]+", "-", unicodedata.normalize("NFD", s.lower().replace("&", "and")).encode("ascii", "ignore").decode()).strip("-")
MAIL = {
    "en": {"alert": "Breach alert: {t}", "weekly": "This week in breaches – {d}", "read": "What happened and what to do", "intro": "Here are this week's incidents and scam alerts.", "manage": "You get this because you signed up for alerts. Change your choices or unsubscribe using the link below."},
    "de": {"alert": "Datenleck-Alarm: {t}", "weekly": "Die Datenlecks der Woche – {d}", "read": "Was passiert ist und was Sie tun sollten", "intro": "Hier sind die Vorfälle und Betrugswarnungen dieser Woche.", "manage": "Sie erhalten dies, weil Sie Alarme abonniert haben. Auswahl ändern oder abbestellen über den Link unten."},
    "fr": {"alert": "Alerte fuite de données : {t}", "weekly": "Les fuites de la semaine – {d}", "read": "Ce qui s'est passé et que faire", "intro": "Voici les incidents et alertes arnaque de la semaine.", "manage": "Vous recevez ceci car vous êtes inscrit aux alertes. Modifiez vos choix ou désinscrivez-vous via le lien ci-dessous."},
    "it": {"alert": "Avviso fuga di dati: {t}", "weekly": "Le fughe di dati della settimana – {d}", "read": "Cosa è successo e cosa fare", "intro": "Ecco gli incidenti e gli avvisi truffa della settimana.", "manage": "Ricevete questa e-mail perché siete iscritti agli avvisi. Modificate le scelte o disiscrivetevi con il link qui sotto."},
    "es": {"alert": "Alerta de filtración: {t}", "weekly": "Las filtraciones de la semana – {d}", "read": "Qué pasó y qué hacer", "intro": "Estos son los incidentes y alertas de estafa de la semana.", "manage": "Recibes esto porque te suscribiste a las alertas. Cambia tus opciones o date de baja con el enlace de abajo."},
}


def mem(lang):
    p = CONTENT / "translations" / f"{lang}.json"
    return json.loads(p.read_text()) if p.exists() else {}


def tr(x, lang, m):
    """Translated title/summary/advice, and the matching page URL (English page if not translated)."""
    ok = lang == "en" or (x["title"] in m and x["summary"] in m)
    t = (lambda s: m.get(s, s)) if lang != "en" and ok else (lambda s: s)
    root = lroot(lang) if ok else "en/"
    return t(x["title"]), t(x["summary"]), [t(a) for a in x.get("advice") or []], f"{BASE}/{root}incident/{x['id']}.html"


def tag(v):
    return {"operator": "contains", "field": "subscriber.tags", "value": v}


def create(key, subject, body, filters):
    r = requests.post(API, headers={"Authorization": f"Token {key}"}, timeout=60, json={
        "subject": subject, "body": body, "filters": filters,
        "status": "about_to_send" if MODE == "send" else "draft"})
    if r.status_code >= 300:
        print(f"[notify] Buttondown error {r.status_code}: {r.text[:300]}", file=sys.stderr)
        return False
    return True


STOP = {"group", "bank", "banks", "international", "department", "services", "systems", "energy", "digital", "national",
        "health", "airport", "university", "ministry", "insurance", "securities", "communications", "solutions", "holdings",
        "authority", "municipalities", "supermarkets", "company", "global", "office", "agency", "federal", "state", "county",
        "limited", "airlines", "financial", "technologies", "technology", "network", "networks", "swiss", "british",
        "american", "america", "europe", "french", "german", "italian", "spanish", "japan", "canada", "australia", "public", "private"}


def brand_list():
    f = CONTENT / "brands.json"
    return json.loads(f.read_text())["items"] if f.exists() else []


def company_tags(org, brands):
    """All alert tags an incident at `org` should reach. A subscriber who typed "Galaxus" gets
    the "Digitec Galaxus" incident; one who typed "PostFinance" gets Swiss Post group incidents."""
    tags = {slug(org)}
    tags |= {slug(w) for w in re.split(r"[^\w]+", org) if len(w) >= 5 and w.lower() not in STOP}
    low = org.lower()
    for b in brands:
        names = [b["brand"]] + b.get("names", [])
        if any(re.search(r"(?<!\w)" + re.escape(n.lower()) + r"(?!\w)", low) for n in names):
            tags |= {slug(n) for n in names if "." not in n}
    return sorted("company-" + t for t in tags if t)


def alerts(key, items, state):
    state.setdefault("anon", [])
    state.setdefault("named", [])
    ok = ("confirmed", "reported", "claimed", "resolved")
    new = [x for x in items if x["id"] not in state["sent"] and x["status"] in ok]
    # an incident first logged without a name (anonymised claim) gets its company alert once it is named
    named_later = [x for x in items if x.get("org") and x["id"] in state["anon"] and x["id"] not in state["named"] and x["status"] in ok]
    brands = brand_list()
    for x in sorted(new + named_later, key=lambda i: i["date"]):
        for lang in LANGS:
            m = mem(lang)
            title, summary, advice, url = tr(x, lang, m)
            L, M = T[lang], MAIL[lang]
            body = (f"**{L['status'][x['status']]}** · {x['date']} · {x.get('org') or ''}\n\n{summary}\n\n"
                    + ("".join(f"- {a}\n" for a in advice) + "\n" if advice else "")
                    + f"[{M['read']}]({url})\n\n---\n{M['manage']}")
            ors = [tag(t) for t in company_tags(x["org"], brands)] if x.get("org") else []
            if (x.get("records") or 0) >= MAJOR and x["id"] not in state["sent"]:
                ors.append(tag("major"))
            if not ors:
                continue
            filters = {"predicate": "and", "filters": [tag(f"lang-{lang}")], "groups": [{"predicate": "or", "filters": ors, "groups": []}]}
            create(key, M["alert"].format(t=title), body, filters)
        if x["id"] not in state["sent"]:
            state["sent"].append(x["id"])
        if not x.get("org") and x["id"] not in state["anon"]:
            state["anon"].append(x["id"])
        if x.get("org") and x["id"] in state["anon"] and x["id"] not in state["named"]:
            state["named"].append(x["id"])
    print(f"[notify] alerts prepared for {len(new)} new and {len(named_later)} newly named incident(s) ({MODE})")


def weekly(key, items, scams, state):
    today = dt.date.today()
    y, w, wd = today.isocalendar()
    wk = f"{y}-W{w:02d}"
    if wd != 1 or state.get("last_weekly") == wk:  # Mondays only, once
        return
    since = (today - dt.timedelta(days=7)).isoformat()
    lst = [x for x in items if x["date"] >= since]
    sc = [s for s in scams if s["date"] >= since]
    if not lst:
        return
    prev = today - dt.timedelta(days=7)
    pk = f"{prev.isocalendar()[0]}-W{prev.isocalendar()[1]:02d}"
    for lang in LANGS:
        m, M, L = mem(lang), MAIL[lang], T[lang]
        rows = []
        for x in sorted(lst, key=lambda i: (i["date"], i["confidence"]), reverse=True)[:25]:
            title, summary, _, url = tr(x, lang, m)
            rows.append(f"- **[{title}]({url})** – {L['status'][x['status']]}")
        scam_rows = [f"- {m.get(s['title'], s['title']) if lang != 'en' else s['title']}" for s in sc]
        root = lroot(lang)
        wi = next((x["text"] for x in json.loads((CONTENT / "weekly_intro.json").read_text()).get("items", []) if x["week"] == pk), None) if (CONTENT / "weekly_intro.json").exists() else None
        intro = (m.get(wi, wi if lang == "en" else None) if wi else None) or M["intro"]
        body = (f"{intro}\n\n" + "\n".join(rows)
                + (f"\n\n## {L['scams_h']}\n" + "\n".join(scam_rows) if scam_rows else "")
                + f"\n\n[{L['weekly_label']}]({BASE}/{root}weekly/{pk}.html)\n\n---\n{M['manage']}")
        create(key, M["weekly"].format(d=today.isoformat()), body, {"predicate": "and", "groups": [], "filters": [tag("weekly"), tag(f"lang-{lang}")]})
    state["last_weekly"] = wk
    print(f"[notify] weekly briefing prepared ({MODE})")


def owner_report(key, state):
    """Mondays: a private summary of the agent's work for the site owner (subscriber tag 'owner')."""
    today = dt.date.today()
    y, w, wd = today.isocalendar()
    wk = f"{y}-W{w:02d}"
    if wd != 1 or state.get("last_owner") == wk:
        return
    rl = CONTENT / "run_log.json"
    runs = json.loads(rl.read_text()).get("runs", []) if rl.exists() else []
    since = (today - dt.timedelta(days=7)).isoformat()
    week = [r for r in runs if r["at"][:10] >= since]
    tot = lambda k: sum(len(r.get(k) or []) if isinstance(r.get(k), list) else (r.get(k) or 0) for r in week)
    lines = [f"Agent runs in the last 7 days: {len(week)}",
             f"New incidents: {tot('new')} · updated: {tot('updated')} · added from history: {tot('backfilled')}",
             f"Second sources added: {tot('second_sources')} · dead links fixed: {tot('links_fixed')} · scam alerts: {tot('scam_alerts')}",
             f"Searches: {tot('searches')}"]
    if not week:
        lines.append("WARNING: no agent run was logged this week – check the scheduled task.")
    notes = [n for r in week for n in (r.get("problems") or [])]
    if notes:
        lines += ["", "Could not verify or needs you:"] + [f"- {n}" for n in notes[:20]]
    social = sorted((CONTENT / "social").glob("*.md")) if (CONTENT / "social").exists() else []
    fresh = [f.name for f in social if f.stem[:10] >= since]
    if fresh:
        lines += ["", "Social post drafts ready in content/social/: " + ", ".join(fresh)]
    sugg = CONTENT / "checker_suggestions.md"
    if sugg.exists() and "- [ ]" in sugg.read_text():
        lines += ["", "Scam checker: new rule suggestions waiting in content/checker_suggestions.md"]
    lr = CONTENT / "link_report.json"
    if lr.exists():
        dead = json.loads(lr.read_text()).get("dead", [])
        if dead:
            lines.append(f"Dead source links still open: {len(dead)}")
    create(key, f"Cyber Warning – weekly agent report {wk}", "\n".join(lines), {"predicate": "and", "groups": [], "filters": [tag("owner")]})
    state["last_owner"] = wk
    print("[notify] owner report prepared")


def main():
    key = os.environ.get("BUTTONDOWN_API_KEY")
    items = json.loads((CONTENT / "incidents.json").read_text())["items"]
    scams = json.loads((CONTENT / "scams.json").read_text())["items"] if (CONTENT / "scams.json").exists() else []
    state = json.loads(STATE.read_text()) if STATE.exists() else {"sent": [], "initialized": False}
    if not state.get("initialized"):
        state = {"sent": [x["id"] for x in items], "initialized": True}
        STATE.write_text(json.dumps(state, indent=1))
        print("[notify] first run: recorded existing incidents, no emails sent")
        return
    if not key:
        print("[notify] no BUTTONDOWN_API_KEY – skipping")
        return
    alerts(key, items, state)
    weekly(key, items, scams, state)
    owner_report(key, state)
    STATE.write_text(json.dumps(state, indent=1))


if __name__ == "__main__":
    main()
