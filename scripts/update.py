#!/usr/bin/env python3
"""
Builds the whole website from the agent's content files. No server, no keys.

  content/incidents.json, content/scams.json
     -> every language edition (en at /, de at /de/, fr, it, es)
        home page (pre-rendered for Google), one page per incident,
        country/sector/company pages (only where there is enough content),
        about, contact, data files for the page script, sitemap.xml, robots.txt, 404.html

An edition only contains incidents the agent translated for it, so readers
only see what is relevant to them (see AGENT.md).
"""
import datetime as dt
import html
import json
from urllib.parse import quote
import re
import sys
import unicodedata
from pathlib import Path

from babel import Locale
from babel.dates import format_date

sys.path.insert(0, str(Path(__file__).resolve().parent))
from i18n import LANGS, T, IMPACT_RULES, MAIN_LANG, EN_ROOT  # noqa: E402
from i18n_extra import X  # noqa: E402
from i18n_scam import SC  # noqa: E402
from i18n_pages import PG  # noqa: E402
from legal import LEGAL  # noqa: E402
for _l in T:
    T[_l].update(PG.get(_l, PG["en"]))
    T[_l].update(X[_l])
    _sig = dict(T[_l]["sig"]); _sig.update(SC[_l]["sig2"])
    T[_l].update(SC[_l]); T[_l]["sig"] = _sig

ROOT = Path(__file__).resolve().parent.parent
SITE = ROOT / "site"
CONTENT = ROOT / "content"
CFG = json.loads((ROOT / "scripts" / "config.json").read_text())
BASE = CFG["site_url"].rstrip("/")
BRAND = CFG.get("brand", "Cyber Warning")
MIN = CFG.get("landing_min", {"country": 5, "sector": 5, "company": 2})
NOW = dt.datetime.now(dt.timezone.utc)
TODAY = NOW.date()
e = lambda s: html.escape(str(s if s is not None else ""), quote=True)
slug = lambda s: re.sub(r"[^a-z0-9]+", "-", unicodedata.normalize("NFD", s.lower().replace("&", "and")).encode("ascii", "ignore").decode()).strip("-")
GENERATED = []  # every file we write, so stale ones can be removed


import hashlib as _hl, os
def _v(name):
    try: return _hl.md5(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),"..","site","assets",name),"rb").read()).hexdigest()[:8]
    except OSError: return "0"
# Editions kept out of search engines until their content is translated (they stay reachable via the language switch)
HIDDEN_LANGS = {"fr", "it"}


def pretty(u):
    """Cloudflare Pages serves /x.html at /x and /dir/index.html at /dir/ – use those addresses everywhere."""
    u = re.sub(r"(^|/)index\.html$", r"\1", u)
    return re.sub(r"\.html$", "", u)


_HREF = re.compile(r'href="(?!https?:|mailto:|#|//|data:)([^"#?]*?)\.html((?:[?#][^"]*)?)"')


def _pretty_links(text):
    def fix(m):
        path, tail = m.group(1), m.group(2)
        if path == "index" or path.endswith("/index"):
            path = path[:-5] or "./"
        return f'href="{path}{tail}"'
    return _HREF.sub(fix, text)


def out(rel, text):
    if rel.endswith(".html") and rel != "404.html":
        text = _pretty_links(text)
    p = SITE / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    GENERATED.append(p)


# ---------- helpers per language ----------
class Ed:
    def __init__(self, lang):
        self.lang, self.L, self.meta = lang, T[lang], LANGS[lang]
        self.loc = Locale.parse(self.meta["locale"])
        self.root = (self.meta["path"] + "/") if self.meta["path"] else ""

    def country(self, cc):
        return self.loc.territories.get(cc, cc)

    def sector(self, s):
        return self.L["sectors_map"].get(s, s)

    def date(self, iso, fmt="d MMM y"):
        if self.lang == "de" and fmt.startswith("d "):
            fmt = "d. " + fmt[2:]  # Swiss German: 21. Dez. 2026
        return format_date(dt.date.fromisoformat(iso), fmt, locale=self.loc)

    def url(self, rel=""):
        return f"{BASE}/{self.root}{rel}"

    def file(self, rel):
        return f"{self.root}{rel or 'index.html'}"


def depth_prefix(file_rel):
    return "../" * file_rel.count("/")


def impact_idx(x):
    text = " ".join(x.get("data_types_en") or x.get("data_types") or []).lower()
    return [i for i, keys in enumerate(IMPACT_RULES) if any(k in text for k in keys)]


TRMEM = {}
TR_FIELDS = ["org", "title", "summary", "status_note", "advice", "data_types", "channel", "looks_like", "do", "basis"]


def localize(x, lang):
    """Every edition shows every incident. Text comes from the translation memory
    (filled by scripts/translate.py). If title or summary isn't translated yet, the
    incident is shown in English and links to the English page."""
    y = dict(x)
    y["data_types_en"] = x.get("data_types")
    if lang == "en":
        y["tr"] = True
        return y
    mem = TRMEM.setdefault(lang, json.loads((CONTENT / "translations" / f"{lang}.json").read_text()) if (CONTENT / "translations" / f"{lang}.json").exists() else {})
    y["tr"] = all(x.get(f) in mem for f in ("title", "summary") if x.get(f))
    if x.get("history"):
        y["history"] = [dict(h, change=mem.get(h.get("change", ""), h.get("change", ""))) for h in x["history"]]
    if y["tr"]:
        for f in TR_FIELDS:
            v = x.get(f)
            if isinstance(v, str):
                y[f] = mem.get(v, v)
            elif isinstance(v, list):
                y[f] = [mem.get(t, t) for t in v]
    return y


# ---------- page parts ----------
def org_ld(ed):
    d = {"@context": "https://schema.org", "@graph": [
        {"@type": "Organization", "@id": f"{BASE}/#org", "name": BRAND, "url": f"{BASE}/", "logo": f"{BASE}/assets/og.png",
         "areaServed": "CH", "description": ed.L["site_desc"]},
        {"@type": "WebSite", "@id": f"{BASE}/#site", "name": BRAND, "url": f"{BASE}/", "inLanguage": ed.lang, "publisher": {"@id": f"{BASE}/#org"}}]}
    return f'<script type="application/ld+json">{json.dumps(d, ensure_ascii=False)}</script>'


def fit_desc(desc, ed):
    desc = " ".join(str(desc or "").split())
    if len(desc) < 70:
        desc = (desc + (" – " if desc else "") + ed.L["site_desc"]).strip()
    if len(desc) > 160:
        desc = desc[:157].rsplit(" ", 1)[0].rstrip(",;:–-") + "…"
    return desc


def head(ed, file_rel, title, desc, alternates, og_type="website", extra=""):
    p = depth_prefix(file_rel)
    desc = fit_desc(desc, ed)
    canon = pretty(f"{BASE}/{file_rel}")
    alternates = {l: pretty(u) for l, u in alternates.items() if l not in HIDDEN_LANGS}
    if ed.lang in HIDDEN_LANGS and 'name="robots"' not in extra:
        extra = '<meta name="robots" content="noindex,follow">' + extra
    alt = "".join(f'<link rel="alternate" hreflang="{l}" href="{e(u)}">' for l, u in alternates.items())
    if MAIN_LANG in alternates:
        alt += f'<link rel="alternate" hreflang="x-default" href="{e(alternates[MAIN_LANG])}">'
    ver = f'<meta name="google-site-verification" content="{e(CFG["google_site_verification"])}">' if CFG.get("google_site_verification") else ""
    return f"""<!DOCTYPE html><html lang="{ed.lang}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)}</title><meta name="description" content="{e(desc)}">
<link rel="canonical" href="{e(canon)}">{alt}{ver}{feed_link(ed)}
<meta property="og:type" content="{og_type}"><meta property="og:title" content="{e(title)}"><meta property="og:description" content="{e(desc)}">
<meta property="og:url" content="{e(canon)}"><meta property="og:image" content="{BASE}/assets/og.png"><meta name="twitter:card" content="summary_large_image">
<link rel="icon" href="{p}assets/favicon.svg" type="image/svg+xml"><link rel="stylesheet" href="{p}assets/style.css?v={_v("style.css")}">
<script src="{p}assets/site-config.js?v={_v("site-config.js")}"></script>{org_ld(ed)}{extra}</head><body data-lang="{ed.lang}" data-prefix="{p}">"""


LNAME = {"de": "Deutsch", "en": "English", "fr": "Français", "it": "Italiano"}
NAV = [("tools/scam-check.html", "n_msg"), ("check.html", "n_company"), ("warnings.html", "n_warn"),
       ("incidents.html", "n_inc"), ("map.html", "n_map"), ("guides/", "n_guides"), ("alerts.html", "n_alert")]


def header(ed, file_rel, alternates):
    p = depth_prefix(file_rel)
    home = p + ed.root
    L = ed.L
    here = file_rel[len(ed.root):] if file_rel.startswith(ed.root) else file_rel
    sw = "".join(
        f'<a href="{e(p + LANGS[l]["path"] + ("/" if LANGS[l]["path"] else "") + (rel_of(alternates[l], l)))}" hreflang="{l}"{" aria-current=page" if l == ed.lang else ""}>{LNAME[l]}</a>'
        for l in LANGS if l in alternates)
    def cur(rel):
        return ' aria-current="page"' if (here == rel or (rel.endswith("/") and here.startswith(rel))) else ""
    nav = "".join(f'<a href="{e(home + rel)}"{cur(rel)}>{e(L[k])}</a>' for rel, k in NAV)
    return f"""<header class="top"><div class="wrap top-in">
<a class="brand" href="{e(home or './')}"><span class="dot"></span><span data-brand>{e(BRAND)}</span></a>
<button class="menu-btn" type="button" aria-expanded="false" aria-controls="site-nav"><span class="burger" aria-hidden="true"></span><span>{e(L['menu'])}</span></button>
<nav id="site-nav" aria-label="{e(L['menu'])}">{nav}</nav>
<details class="langs"><summary aria-label="Sprache / Language">{ed.lang.upper()}</summary><div class="lang-menu">{sw}</div></details></div></header>
<div id="lang-hint" class="lang-hint" hidden></div>"""


def rel_of(url, lang):
    root = f"{BASE}/" + (LANGS[lang]["path"] + "/" if LANGS[lang]["path"] else "")
    r = url[len(root):] if url.startswith(root) else ""
    return r


def footer(ed, file_rel):
    p = depth_prefix(file_rel)
    L = ed.L
    return f"""<footer class="foot"><div class="wrap foot-in">
<div><b data-brand>{e(BRAND)}</b> · {e(L['foot1'])}<br>{e(L['foot2'])}</div>
<div class="links"><a href="{p}{ed.root}guides/">{e(L['nav_guides'])}</a><a href="{p}{ed.root}weekly/">{e(L['weekly_label'])}</a><a href="{p}{ed.root}about.html">{e(L['about'])}</a><a href="{p}{ed.root}contact.html">{e(L['contact'])}</a><a href="{p}{lroot(ed)}privacy.html">{e(L['privacy'])}</a><a href="{p}{lroot(ed)}impressum.html">{e(L['imprint'])}</a><a href="{p}{lroot(ed)}terms.html">{e(L['ai_terms'])}</a><a href="{p}{feed_root(ed)}feed.xml">RSS</a></div>
</div></footer>
<script src="{p}assets/site.js?v={_v("site.js")}"></script>"""


def lroot(ed):
    """Folder of the legal pages for an edition: German at the root, English for the others."""
    return ed.root if ed.lang in LEGAL else EN_ROOT


def card(ed, x, p, short=True):
    L = ed.L
    href = f"{p}{ed.root if x.get('tr', True) else EN_ROOT}incident/{e(x['id'])}.html"
    facts = [ed.date(x["date"]), ed.country(x["country"]), ed.sector(x["sector"]), L["type"].get(x["type"], x["type"])]
    if x.get("actor"):
        facts.append(f"{L['actor']}: <b>{e(x['actor'])}</b>")
    if x.get("records"):
        facts.append(f"{L['records']}: <b>{big(x['records'], ed)}</b>")
    tips = (x.get("advice") or [])[:3] + [L["impact"][i] for i in impact_idx(x)][: (1 if x.get("advice") else 3)]
    n = len(x.get("sources") or [])
    return f"""<article class="inc" data-id="{e(x['id'])}">
<div class="inc-top"><span class="badge {e(x['status'])}">{e(L['status'][x['status']])}</span>
<span class="meter" title="{e(L['certainty'])}">{e(L['certainty'])} <b><i style="width:{int(x['confidence'])}%"></i></b> {int(x['confidence'])}</span>
<span>· {e(L['sources_n'].format(n=n))}</span></div>
<h3><a href="{href}">{e(x['title'])}</a></h3>
<div class="facts">{''.join(f'<span>{f if "<b>" in str(f) else e(f)}</span>' for f in facts)}</div>
<p>{e(x['summary'])}</p>
{f'<div class="todo small"><b>{e(L["todo"])}</b><ul>' + ''.join(f'<li>{e(t)}</li>' for t in tips[:4]) + '</ul></div>' if tips else ''}
<div class="srcs"><a href="{href}">{e(L['full'])}</a></div></article>"""


BIGW = {"de": (" Mrd.", " Mio."), "fr": (" Mrd", " mio"), "it": (" mrd", " mln")}


def big(n, ed):
    w = BIGW.get(ed.lang, (" bn", " M"))
    d = (lambda x: f"{x:.1f}") if ed.lang == "en" else (lambda x: f"{x:.1f}".replace(".", ","))
    if n >= 1e9: return d(n / 1e9) + w[0]
    if n >= 1e6: return d(n / 1e6) + w[1]
    return f"{n:,}".replace(",", "'")


CHANNELS = [("email", ("mail",)), ("sms", ("sms", "text")), ("phone", ("phone", "telefon", "anruf", "call", "téléphone", "telefono", "appel", "chiamat")),
            ("whatsapp", ("whatsapp", "messenger", "telegram", "signal")), ("social", ("social", "facebook", "instagram", "tiktok", "linkedin", "x.com")),
            ("web", ("web", "site", "anzeige", "inserat", "ads", "annonce", "annunci", "search", "google")), ("post", ("letter", "brief", "courrier", "lettera", "post "))]


def channels_of(txt):
    t = (txt or "").lower() + " "
    return [k for k, keys in CHANNELS if any(w in t for w in keys)]


def scam_card(ed, s, p):
    L = ed.L
    rel = f' <a href="{p}{ed.root}incident/{e(s["related"])}.html">{e(L["about_breach"])}</a>' if s.get("related") and s.get("_has_related") else ""
    return f"""<article class="scam" id="{e(s.get('id', ''))}" data-ch="{' '.join(channels_of(s.get('channel')))}" data-cc="{' '.join(s.get('countries') or [])}"><div class="inc-top"><span class="badge alert">{e(L['alert'])}</span><span>{e(ed.date(s['date']))}</span><span>· {e(s['channel'])}</span></div>
<h3>{e(s['title'])}</h3><p><b>{e(L['looks'])}</b> {e(s['looks_like'])}</p>
<ul>{''.join(f'<li>{e(d)}</li>' for d in s.get('do', []))}</ul><p class="hint">{e(s['basis'])}{rel}</p></article>"""


def bars(pairs, total=None):
    m = max([n for _, n in pairs] or [1])
    return "".join(f'<li><i style="width:{100*n/m:.0f}%"></i><span>{e(k)}</span><span>{n}{f" · {round(100*n/total)}%" if total else ""}</span></li>' for k, n in pairs)


def tally(items, key):
    d = {}
    for x in items:
        d[key(x)] = d.get(key(x), 0) + 1
    return sorted(d.items(), key=lambda kv: -kv[1])


def days(x):
    return (TODAY - dt.date.fromisoformat(x["date"])).days


# ---------- Content Security Policy ----------
# Which sources the browser may load code and content from. Starts in report-only mode (CSP_ENFORCE = False):
# nothing is blocked, violations are reported to the worker (/csp) and shown on the admin page.
CSP_ENFORCE = False
def newsletter_on():
    cfg = (ROOT / "site" / "assets" / "site-config.js").read_text() if (ROOT / "site" / "assets" / "site-config.js").exists() else ""
    return bool(re.search(r'newsletterAction:\s*"https://', cfg))
EMAIL_PH = {"de": "name@beispiel.ch", "en": "name@example.com", "fr": "nom@exemple.ch", "it": "nome@esempio.ch"}

def feed_root(ed):
    """Feeds exist for the visible editions; hidden ones point to the English feed."""
    return EN_ROOT if ed.lang in HIDDEN_LANGS else ed.root


def feed_link(ed):
    return f'<link rel="alternate" type="application/rss+xml" title="{e(BRAND)}" href="{BASE}/{feed_root(ed)}feed.xml">'


def build_feeds(eds, items, scams):
    """RSS 2.0 feeds: newest incidents and scam warnings per visible language, plus a Swiss-only feed.
    Only title, a short summary and the link – the full page stays on the site."""
    from email.utils import format_datetime
    def rfc(iso):
        return format_datetime(dt.datetime.fromisoformat(iso[:10]).replace(hour=6, tzinfo=dt.timezone.utc))
    def short(t, n=300):
        t = re.sub(r"\s+", " ", t or "").strip()
        return t if len(t) <= n else t[:n].rsplit(" ", 1)[0] + " …"
    for l, ed in eds.items():
        if l in HIDDEN_LANGS:
            continue
        L = ed.L
        inc = [x for x in items[l] if x.get("tr")]
        def entries(lst, with_scams):
            rows = []
            for x in lst:
                when = x.get("first_seen") or x["date"]
                rows.append((when, x["title"], short(x.get("summary")), pretty(ed.url(f"incident/{x['id']}.html")), x["id"]))
            if with_scams:
                for w in scams[l]:
                    desc = w.get("looks_like")
                    desc = desc[0] if isinstance(desc, list) and desc else desc if isinstance(desc, str) else w.get("channel", "")
                    rows.append((w["date"], w["title"], short(desc), pretty(ed.url("warnings.html")) + "#" + w["id"], "warning-" + w["id"]))
            rows.sort(key=lambda r: r[0], reverse=True)
            return rows[:50]
        for name, rows, title in (
            ("feed.xml", entries(inc, True), f"{BRAND} – {L['feed_all']}"),
            ("feed-ch.xml", entries([x for x in inc if x["country"] == "CH"], False), f"{BRAND} – {L['feed_ch']}"),
        ):
            self_url = f"{BASE}/{ed.root}{name}"
            body = "".join(
                f"<item><title>{e(t)}</title><link>{e(u)}</link><guid isPermaLink=\"false\">{e(g)}</guid>"
                f"<pubDate>{rfc(w)}</pubDate><description>{e(d)}</description></item>\n" for w, t, d, u, g in rows)
            out(ed.root + name, f'''<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom"><channel>
<title>{e(title)}</title><link>{e(pretty(ed.url("index.html")))}</link><description>{e(L["feed_desc"])}</description>
<language>{"de-CH" if l == "de" else l}</language><atom:link href="{e(self_url)}" rel="self" type="application/rss+xml"/>
<lastBuildDate>{format_datetime(dt.datetime.now(dt.timezone.utc))}</lastBuildDate>
{body}</channel></rss>
''')

def retired_redirects():
    """301s for pages that once existed (removed incidents, old languages, old weekly pages),
    so Google and old links land on a useful page instead of a 404."""
    site = ROOT / "site"
    def exists(p):
        p = p.strip("/")
        return p == "" or (site / (p + ".html")).exists() or (site / p / "index.html").exists()
    cur = {x["id"] for x in json.loads((ROOT / "content" / "incidents.json").read_text())["items"]}
    pub_f = ROOT / "content" / "published_ids.json"
    pub = set(json.loads(pub_f.read_text())) if pub_f.exists() else set()
    if not cur <= pub:
        pub |= cur
        pub_f.write_text(json.dumps(sorted(pub), indent=0) + "\n")
    ret_f = ROOT / "content" / "retired_paths.json"
    paths = set(json.loads(ret_f.read_text())) if ret_f.exists() else set()
    for i in pub - cur:
        for pre in ("", "en/", "fr/", "it/"):
            paths.add(pre + "incident/" + i)
    rules = []
    for p in sorted(paths):
        p = p.strip("/")
        if not p or exists(p):
            continue
        parts = p.split("/")
        pre = ""
        if parts[0] in ("en", "fr", "it", "de", "es"):
            pre = {"de": "", "es": "en/"}.get(parts[0], parts[0] + "/")
            parts = parts[1:]
        rest = "/".join(parts)
        if rest and exists(pre + rest):
            target = pre + rest
        elif parts and parts[0] in ("incident", "country", "month", "sector", "type"):
            target = pre + "incidents"
        elif parts and parts[0] == "weekly":
            target = pre + "weekly/"
        elif parts and parts[0] == "guides":
            target = pre + "guides/"
        else:
            target = pre
        if not exists(target):
            target = pre if exists(pre) else ""
        rules.append(f"/{p} /{target} 301")
    return "\n".join(rules[:1900]) + ("\n" if rules else "")

def csp_header():
    cfg = (ROOT / "site" / "assets" / "site-config.js").read_text() if (ROOT / "site" / "assets" / "site-config.js").exists() else ""
    ads = bool(re.search(r'adsenseClient:\s*"ca-pub', cfg))
    nl = re.search(r'newsletterAction:\s*"(https://[^/"]+)', cfg)
    ad_hosts = " https://pagead2.googlesyndication.com https://*.googlesyndication.com https://*.doubleclick.net https://*.google.com https://*.gstatic.com https://*.adtrafficquality.google" if ads else ""
    d = {
        "default-src": "'self'",
        "script-src": "'self' 'wasm-unsafe-eval' https://static.cloudflareinsights.com https://challenges.cloudflare.com" + ad_hosts,
        "style-src": "'self' 'unsafe-inline'",
        "img-src": "'self' data: blob: https://tile.openstreetmap.org" + ad_hosts,
        "font-src": "'self'",
        "connect-src": "'self' https://ai.cyber-warning.ch https://cloudflareinsights.com" + ad_hosts,
        "frame-src": "https://challenges.cloudflare.com" + ad_hosts,
        "worker-src": "'self' blob:",
        "form-action": "'self'" + (" " + nl.group(1) if nl else " https://buttondown.com"),
        "base-uri": "'self'",
        "object-src": "'none'",
        "frame-ancestors": "'none'",
        "report-uri": "https://ai.cyber-warning.ch/csp",
    }
    name = "Content-Security-Policy" if CSP_ENFORCE else "Content-Security-Policy-Report-Only"
    return name + ": " + "; ".join(f"{k} {v}" for k, v in d.items())


# ---------- pages ----------
def data_block(name, obj):
    """Page data as a non-executable JSON block (allowed by the Content Security Policy, unlike inline scripts)."""
    return f'<script type="application/json" id="d-{name}">{json.dumps(obj, ensure_ascii=False).replace("</", "<\\/")}</script>'


def page_js(ed, p):
    L = ed.L
    js = {k: L[k] for k in ("near", "rest", "n_of", "n_found", "no_hit", "no_match", "status", "type", "sources_n", "certainty", "records", "actor", "todo", "full", "impact", "ago_min", "ago_h", "updated_ago", "all_countries", "load_err", "other_lang", "sectors_map", "month_all")}
    js["langs"] = {l: {"home": p + (LANGS[l]["path"] + "/" if LANGS[l]["path"] else ""), "hint": T[l]["other_lang"]} for l in LANGS}
    return data_block("I18N", js)


def mini(ed, x, p):
    """Short line for lists on the home page."""
    href = f"{p}{ed.root if x.get('tr', True) else EN_ROOT}incident/{e(x['id'])}.html"
    return (f'<li><a href="{href}"><b>{e(x["title"])}</b></a><span class="hint">{e(ed.date(x["date"]))} · '
            f'<span class="badge {e(x["status"])}">{e(ed.L["status"][x["status"]])}</span></span></li>')


def home_map(ed, p, home):
    """Small map of all incidents on the home page. Leaflet (self-hosted) is only loaded when the map scrolls into view (see site.js)."""
    L = ed.L
    v = f"{p}assets/vendor/leaflet/"
    js = {"status": L["status"], "full": L["full"], "load_err": L["load_err"], "in_view": L["map_in_view"], "none": L["map_none"], "no_town": L["map_no_town"], "mini": True}
    files = [v + "leaflet.css", v + "MarkerCluster.css", v + "MarkerCluster.Default.css"]
    scripts = [v + "leaflet.js", v + "leaflet.markercluster.js", f"{p}assets/map.js?v={_v('map.js')}"]
    return f"""<section class="card home-map" data-css="{e(json.dumps(files))}" data-js="{e(json.dumps(scripts))}"><div class="card-head"><h2>{e(L['map_title'])}</h2><a href="{home}map.html">{e(L['map_open'])} →</a></div>
<div id="map" class="map-home" role="region" aria-label="{e(L['map_title'])}"></div>
<p class="hint">{e(L['map_legend'])} {''.join(f'<span class="lg"><i class="dot {k}"></i>{e(L["status"][k])}</span>' for k in ("confirmed", "reported", "claimed"))}</p></section>
{data_block("MAPI", js)}"""


def build_home(ed, items, scams, alts, landing, guides=()):
    L, f = ed.L, ed.file("")
    p = depth_prefix(f)
    home = p + ed.root
    d7 = [x for x in items if days(x) <= 7]
    d30 = [x for x in items if days(x) <= 30]
    # Swiss figure: people's records exposed in Swiss cases this year, only confirmed/verified counts
    def _is_ch(x): return "CH" in (x["country"] if isinstance(x["country"], list) else [x["country"]])
    rec = sum(x.get("records") or 0 for x in items if _is_ch(x) and str(x.get("date", ""))[:4] == str(TODAY.year) and re.search("confirmed|verified", x.get("records_basis") or "", re.I))
    ch = [x for x in items if x["country"] == "CH"][:6] or items[:6]
    what = "".join(f'<li><b>{e(h)}</b><span>{e(t)}</span></li>' for h, t in L["h_what"])
    tiles = "".join(f'<a class="tile" href="{e(home + rel)}"><b>{e(t)}</b><span>{e(d)}</span><i aria-hidden="true">→</i></a>' for rel, t, d in L["tiles"])
    warn = ("<section class=\"card\"><div class=\"card-head\"><h2>" + e(L["h_warn_h"]) + f'</h2><a href="{home}warnings.html">' + e(L["h_warn_all"]) + ' →</a></div><ul class="mini-list">'
            + "".join(f'<li><a href="{home}warnings.html#{e(s_["id"])}"><b>{e(s_["title"])}</b></a><span class="hint">{e(ed.date(s_["date"]))} · {e(s_["channel"])}</span></li>' for s_ in scams[:4])
            + "</ul></section>") if scams else ""
    body = f"""
<section class="hero"><div class="wrap hero-simple">
<h1>{e(L['h_title'])}</h1><p class="lead">{e(L['h_lead'])}</p>
<form id="home-ck" action="{home}tools/scam-check.html"><label for="home-text"><b>{e(L['home_h1'])}</b> {e(L['home_p'])}</label><textarea id="home-text" rows="4" placeholder="{e(L['ck_ph'])}"></textarea>
<div class="ck-row"><button class="btn" type="submit">{e(L['ck_btn'])}</button><a href="{home}tools/scam-check.html#img">{e(L['home_img'])}</a></div></form>
</div></section>
<main class="wrap">
<section class="tiles-sec"><h2>{e(L['h_tools_h'])}</h2><div class="tiles">{tiles}</div></section>
<section class="card what"><h2>{e(L['h_what_h'])}</h2><ol class="what-list">{what}</ol></section>
<div class="two-col">{warn}
<section class="card"><div class="card-head"><h2>{e(L['h_ch_h'])}</h2><a href="{home}incidents.html">{e(L['h_inc_all'])} →</a></div><ul class="mini-list">{''.join(mini(ed, x, p) for x in ch)}</ul></section></div>
{home_map(ed, p, home)}
<section class="stats">
<div class="stat"><span class="num">{len({x.get('org') or x['id'] for x in d7})}</span><span class="lbl">{e(L['stat_7d'])}</span></div>
<div class="stat"><span class="num">{big(rec, ed) if rec else '–'}</span><span class="lbl">{e(L['stat_rec'].format(y=TODAY.year))}</span></div>
<div class="stat"><span class="num">{len([s for s in scams if days(s) <= 30])}</span><span class="lbl">{e(L['stat_scam'])}</span></div>
<div class="stat"><span class="num">{len([x for x in items if x['date'][:4] == str(TODAY.year)])}</span><span class="lbl">{e(L['stat_year'].format(y=TODAY.year))}</span></div>
</section>
<div class="ad ad-wide" data-slot="top"></div>
{('<section class="card"><div class="card-head"><h2>' + e(L['h_guides_h']) + '</h2><a href="' + home + 'guides/">' + e(L['more_guides']) + ' →</a></div><div class="guide-grid">' + ''.join(f'<a class="guide-card" href="{home}guides/{e(g["slug"])}.html"><b>{e(g["title"])}</b><span>{e(g["description"])}</span></a>' for g in list(guides)[:3]) + '</div></section>') if guides else ''}
{(f'<section class="card newsletter"><h2>{e(L["nl_h"])}</h2><p>{e(L["nl_p"])}</p><form id="nl-form" method="post" target="_blank"><input type="email" name="email" required placeholder="{EMAIL_PH.get(ed.lang, EMAIL_PH["en"])}" aria-label="{e(L["al_email"])}"><button type="submit">{e(L["subscribe"])}</button></form><p class="note" id="nl-note" data-soon="{e(L["nl_soon"])}"></p></section>') if newsletter_on() else ''}
</main>"""
    out(f, head(ed, f, f"{BRAND}: {L['site_title']}", L["site_desc"], alts)
        + header(ed, f, alts) + body + footer(ed, f) + f'<script src="{p}assets/app.js?v={_v("app.js")}"></script></body></html>')
    # data for the page script
    out(f"data/incidents.{ed.lang}.json", json.dumps({"updated": NOW.isoformat(), "items": [
        {k: v for k, v in x.items() if k not in ("history", "sources", "status_note")} | {"impact": impact_idx(x), "n_src": len(x.get("sources") or [])} for x in items]},
        ensure_ascii=False, separators=(",", ":")))


def build_check(ed, items, alts):
    L, f = ed.L, ed.file("check.html")
    p = depth_prefix(f)
    recent = [x for x in items if x.get("data_types") and x.get("org") and x["country"] == "CH"][:6] or [x for x in items if x.get("data_types") and x.get("org")][:6]
    body = f"""<main class="wrap article">
<h1>{e(L['co_title'])}</h1><p class="lead">{e(L['co_intro'])}</p>
<section class="company-check card">
<form class="hero-search" role="search"><input id="hq" type="search" placeholder="{e(L['hero_ph'])}" aria-label="{e(L['n_company'])}" autocomplete="off" autofocus></form>
<div class="hero-row"><label class="hint">{e(L['your_country'])} <select id="my-country"><option value="">{e(L['all_countries'])}</option>{''.join(f'<option value="{c}">{e(ed.country(c))}</option>' for c, _ in sorted(tally(items, lambda x: x['country']), key=lambda kv: ed.country(kv[0])))}</select></label></div>
<div class="recent-chips">{('<span class="hint">' + e(L['recent']) + '</span> ' + ''.join(f'<button class="chip" type="button" data-org="{e(x["org"])}">{e(x["org"])}</button>' for x in recent)) if recent else ''}</div>
<div id="hero-result" class="hero-result" aria-live="polite"></div></section>
<p class="hint">{e(L['co_tip'])} <a href="{p}{ed.root}alerts.html">{e(L['n_alert'])} →</a></p>
<div class="ad ad-wide" data-slot="top"></div></main>"""
    page(ed, "check.html", f"{L['co_title']} | {BRAND}", L["co_intro"], alts, body,
         scripts=page_js(ed, p) + f'<script src="{p}assets/app.js?v={_v("app.js")}"></script>')


def build_incidents_page(ed, items, alts, landing):
    L, f = ed.L, ed.file("incidents.html")
    p = depth_prefix(f)
    browse = ""
    if any(landing.values()):
        parts = []
        for kind, label in (("month", L["months"]), ("country", L["countries"]), ("sector", L["sectors"]), ("company", L["companies"])):
            if landing[kind]:
                parts.append(f"<p><b>{e(label)}:</b> " + " · ".join(f'<a href="{p}{ed.root}{kind}/{e(s)}.html">{e(n)}</a>' for s, n in landing[kind]) + "</p>")
        browse = f'<section class="card browse"><h2>{e(L["browse"])}</h2>{"".join(parts)}</section>'
    body = f"""<main class="wrap layout"><div class="main-col">
<h1>{e(L['incs_title'])}</h1><p class="lead">{e(L['inc_intro'])}</p>
<section id="incidents" class="card"><div class="card-head"><span class="hint" id="inc-count">{e(L['n_of'].format(n=min(10, len(items)), t=len(items)))}</span></div>
<div class="toolbar"><input id="q" type="search" placeholder="{e(L['search_ph'])}" aria-label="{e(L['search_ph'])}">
<select id="my-country" aria-label="{e(L['your_country'])}"><option value="">{e(L['all_countries'])}</option>{''.join(f'<option value="{c}">{e(ed.country(c))}</option>' for c, _ in sorted(tally(items, lambda x: x['country']), key=lambda kv: ed.country(kv[0])))}</select>
<select id="f-status" aria-label="{e(L['by_status'])}"><option value="">{e(L['any_certainty'])}</option>{''.join(f'<option value="{k}">{e(v)}</option>' for k, v in L['status'].items() if k != 'resolved')}</select>
<select id="f-type" aria-label="{e(L['by_type'])}"><option value="">{e(L['anything'])}</option>{''.join(f'<option value="{k}">{e(L["type"].get(k, k))}</option>' for k in sorted({x["type"] for x in items}))}</select>
<select id="f-sector" aria-label="{e(L['f_all_sectors'])}"><option value="">{e(L['f_all_sectors'])}</option>{''.join(f'<option value="{e(k)}">{e(ed.sector(k))}</option>' for k in sorted({x["sector"] for x in items}, key=lambda k: ed.sector(k).lower()))}</select>
<select id="f-month" aria-label="{e(L['month_all'])}"><option value="">{e(L['month_all'])}</option>{''.join(f'<option value="{m}">{e(ed.date(m + "-01", "MMMM y"))}</option>' for m in sorted({x["date"][:7] for x in items}, reverse=True))}</select>
<button id="f-data" class="chip" type="button" aria-pressed="false">{e(L['data_chip'])}</button><button id="f-reset" class="linkbtn" type="button" hidden>{e(L['f_reset'])}</button></div>
<details class="legend"><summary>{e(L['labels_q'])}</summary><ul>{''.join(f'<li><span class="badge {k}">{e(L["status"][k])}</span> {e(t)}</li>' for k, t in zip(["confirmed", "reported", "claimed", "unverified", "denied"], L['legend']))}</ul><p>{e(L['legend_p'])} <a href="{p}{ed.root}contact.html">{e(L['mistake'])}</a></p></details>
<div id="incident-list" class="incidents">{''.join(card(ed, x, p) for x in ([y for y in items if y['country'] == 'CH'] + [y for y in items if y['country'] != 'CH'])[:10])}</div>
<button id="more" class="more" type="button"{'' if len(items) > 10 else ' hidden'}>{e(L['show_more'])}</button></section>
<div class="ad ad-wide" data-slot="mid"></div>
<section class="card"><div class="card-head"><h2>{e(L['map_title'])}</h2><a class="btn" href="{p}{ed.root}map.html">{e(L['map_open'])} →</a></div>
<div class="side-lists"><h3>{e(L['by_status'])}</h3><ol class="bars">{bars([(L['status'][k], n) for k, n in tally(items, lambda x: x['status'])], len(items))}</ol>
<h3>{e(L['by_sector'])}</h3><ol class="bars alt">{bars([(ed.sector(k), n) for k, n in tally(items, lambda x: x['sector'])[:6]])}</ol>
<h3>{e(L['by_type'])}</h3><ol class="bars alt">{bars([(L['type'].get(k, k), n) for k, n in tally(items, lambda x: x['type'])[:6]])}</ol></div></section>
{browse}
</div><aside class="side-col"><div class="ad ad-tall sticky" data-slot="side"></div></aside></main>"""
    page(ed, "incidents.html", f"{L['incs_title']} | {BRAND}", L["inc_intro"], alts, body,
         scripts=page_js(ed, p) + f'<script src="{p}assets/app.js?v={_v("app.js")}"></script>')


def build_map(ed, items, alts):
    L, f = ed.L, ed.file("map.html")
    p = depth_prefix(f)
    v = f"{p}assets/vendor/leaflet/"
    headx = (f'<link rel="stylesheet" href="{v}leaflet.css">'
             f'<link rel="stylesheet" href="{v}MarkerCluster.css">'
             f'<link rel="stylesheet" href="{v}MarkerCluster.Default.css">')
    js = {"status": L["status"], "full": L["full"], "load_err": L["load_err"], "in_view": L["map_in_view"], "none": L["map_none"], "no_town": L["map_no_town"]}
    legend = "".join(f'<span><i class="dot {k}"></i>{e(L["status"][k])}</span>' for k in ("confirmed", "reported", "claimed", "unverified", "denied"))
    body = f"""<main class="wrap map-page">
<h1>{e(L['map_title'])}</h1><p class="lead">{e(L['map_intro'])}</p>
<div class="toolbar map-tools"><span class="view-btns">{''.join(f'<button type="button" class="chip" data-view="{v}">{e(L["map_v_" + v])}</button>' for v in ("ch", "dach", "eu", "world"))}</span>
<input id="m-q" type="search" placeholder="{e(L['search_ph'])}" aria-label="{e(L['search_ph'])}">
<select id="m-status" aria-label="{e(L['by_status'])}"><option value="">{e(L['any_certainty'])}</option>{''.join(f'<option value="{k}">{e(v)}</option>' for k, v in L['status'].items() if k != 'resolved')}</select>
<select id="m-type" aria-label="{e(L['by_type'])}"><option value="">{e(L['anything'])}</option>{''.join(f'<option value="{k}">{e(L["type"].get(k, k))}</option>' for k in sorted({x["type"] for x in items}))}</select>
<select id="m-sector" aria-label="{e(L['f_all_sectors'])}"><option value="">{e(L['f_all_sectors'])}</option>{''.join(f'<option value="{e(k)}">{e(ed.sector(k))}</option>' for k in sorted({x["sector"] for x in items}, key=lambda k: ed.sector(k).lower()))}</select>
<select id="m-month" aria-label="{e(L['month_all'])}"><option value="">{e(L['month_all'])}</option>{''.join(f'<option value="{m}">{e(ed.date(m + "-01", "MMMM y"))}</option>' for m in sorted({x["date"][:7] for x in items}, reverse=True))}</select></div>
<div id="map" class="map-big" role="region" aria-label="{e(L['map_title'])}"></div>
<p class="map-legend hint">{e(L['map_legend'])} {legend}</p>
<section class="card"><div class="card-head"><h2 id="map-count" aria-live="polite"></h2></div><ul id="map-list" class="mini-list"></ul><p id="map-more" class="hint" hidden>{e(L['map_more'])}</p></section>
</main>"""
    scripts = (data_block("MAPI", js)
               + f'<script src="{v}leaflet.js"></script><script src="{v}leaflet.markercluster.js"></script>'
               f'<script src="{p}assets/map.js?v={_v("map.js")}"></script>')
    page(ed, "map.html", f"{L['map_title']} | {BRAND}", L["map_intro"], alts, body, extra_head=headx, scripts=scripts)


def warn_filters(ed, scams):
    if len(scams) < 4:
        return ""
    L = ed.L
    chs = [k for k, _ in CHANNELS if any(k in channels_of(x.get("channel")) for x in scams)]
    ccs = [c for c in ("CH", "DE", "AT", "LI") if any(c in (x.get("countries") or []) for x in scams)]
    cc_sel = (f'<select id="w-cc" aria-label="{e(L["all_countries"])}"><option value="">{e(L["all_countries"])}</option>'
              + "".join(f'<option value="{c}">{e(ed.country(c))}</option>' for c in ccs) + "</select>") if len(ccs) > 1 else ""
    return f"""<div class="toolbar warn-tools"><input id="w-q" type="search" placeholder="{e(L['f_search_warn'])}" aria-label="{e(L['f_search_warn'])}">
<select id="w-ch" aria-label="{e(L['f_all_channels'])}"><option value="">{e(L['f_all_channels'])}</option>{''.join(f'<option value="{k}">{e(L["ch_" + k])}</option>' for k in chs)}</select>{cc_sel}
<button id="w-reset" class="linkbtn" type="button" hidden>{e(L['f_reset'])}</button></div>
<p class="hint" id="w-count" aria-live="polite"></p><p class="hint" id="w-none" hidden>{e(L['f_none'])}</p>"""


def build_warnings(ed, scams, alts):
    L, f = ed.L, ed.file("warnings.html")
    p = depth_prefix(f)
    body = f"""<main class="wrap article wide">
<h1>{e(L['warn_title'])}</h1><p class="lead">{e(L['warn_intro'])}</p>
{warn_filters(ed, scams)}
<div class="scams full" id="warn-list">{''.join(scam_card(ed, s, p) for s in scams) or '<p class="hint">' + e(L['warn_none']) + '</p>'}</div>
<div class="todo"><p>{e(L['warn_report'])}</p><a class="btn" href="https://www.report.ncsc.admin.ch/" target="_blank" rel="noopener">{e(L['warn_report_link'])}</a></div>
<div class="ad ad-wide" data-slot="mid"></div>
<p><a class="btn sec" href="{p}{ed.root}tools/scam-check.html">{e(L['n_msg'])} →</a></p></main>"""
    page(ed, "warnings.html", f"{L['warn_title']} | {BRAND}", L["warn_intro"], alts, body)


# ---------- incident page: keep readers going (check a message, matching guide, other companies) ----------
GUIDE_TITLES = {}
STAY = {
    "en": {"ck_h": "Got a suspicious email, SMS or call about {org}?", "ck_p": "After a data leak, criminals often pose as the company. Paste the message here – we show the warning signs in seconds, for free, and the text never leaves your device.", "ck_btn": "Check message",
           "g_h": "Read next", "co_h": "Check the other companies you use", "co_p": "Were your bank, shop or health insurer hit too? Type a name:", "co_btn": "Check", "co_ph": "e.g. Galaxus, Swisscom…"},
    "de": {"ck_h": "Verdächtige E-Mail, SMS oder Anruf im Namen von {org}?", "ck_p": "Nach einem Datenleck geben sich Betrüger oft als die Firma aus. Fügen Sie die Nachricht hier ein – wir zeigen die Warnzeichen in Sekunden, gratis, und der Text verlässt Ihr Gerät nicht.", "ck_btn": "Nachricht prüfen",
           "g_h": "Weiterlesen", "co_h": "Weitere Firmen prüfen, die Sie nutzen", "co_p": "Wurden auch Ihre Bank, Ihr Shop oder Ihre Krankenkasse gehackt? Namen eingeben:", "co_btn": "Prüfen", "co_ph": "z. B. Galaxus, Swisscom…"},
}
def guide_picks(x):
    t = " ".join(x.get("data_types") or []).lower() + " " + (x.get("sector") or "").lower()
    picks = []
    def add(slug):
        if slug not in picks: picks.append(slug)
    sec = (x.get("sector") or "").lower()
    if re_any(sec, ["financ", "bank", "payment"]):
        add("payment-outage-what-to-do" if x["type"] in ("outage", "ddos", "disruption") else "bank-hacked-is-my-money-safe")
    if re_any(t, ["card", "credit", "payment", "iban", "bank", "karte", "kredit", "zahlung", "konto"]): add("card-fraud-what-to-do")
    if re_any(t, ["password", "login", "credential", "passwort", "zugangsdaten"]): add("hacked-account-recovery")
    if re_any(t, ["birth", "social security", "ahv", "passport", "id card", "identity", "health", "geburt", "ausweis", "pass", "identität", "gesundheit", "versicherten"]): add("identity-theft-what-to-do")
    if re_any(t, ["phone", "mobile", "telefon", "handy"]): add("fake-police-and-support-calls")
    if re_any(t, ["logistic", "parcel", "shipping", "delivery", "paket", "versand", "liefer"]): add("fake-parcel-sms")
    if x["type"] == "ransomware": add("what-is-ransomware")
    if x["type"] in ("data_breach", "extortion", "intrusion", "supply_chain") or x.get("data_types"): add("what-to-do-after-a-data-breach")
    if re_any(t, ["email", "e-mail", "contact", "kontakt"]): add("how-to-spot-phishing")
    return picks
def re_any(t, words):
    return any(w in t for w in words)
def stay_blocks(ed, x, p):
    S_ = STAY.get(ed.lang, STAY["en"])
    out_ = []
    if x["type"] not in ("outage", "ddos", "disruption"):
        org = x.get("org") or ""
        out_.append(f'''<div class="stay stay-ck"><h2>{e(S_["ck_h"].format(org=org) if org else S_["ck_h"].replace(" {org}", "").replace(" von {org}", "").replace(" about {org}", ""))}</h2><p>{e(S_["ck_p"])}</p>
<form class="ck-handoff" action="../tools/scam-check.html"><textarea rows="3" placeholder="{e(ed.L['ck_ph'])}"></textarea><button class="btn" type="submit">{e(S_["ck_btn"])}</button></form></div>''')
    titles = GUIDE_TITLES.get(ed.lang, {})
    gl = [g for g in guide_picks(x) if g in titles][:2]
    if gl:
        out_.append(f'<div class="stay"><h2>{e(S_["g_h"])}</h2><ul class="stay-g">' + "".join(f'<li><a href="../guides/{g}.html">{e(titles[g])} →</a></li>' for g in gl) + "</ul></div>")
    out_.append(f'''<div class="stay"><h2>{e(S_["co_h"])}</h2><p>{e(S_["co_p"])}</p><form class="stay-co" action="../check.html" method="get"><input name="q" type="search" placeholder="{e(S_["co_ph"])}" aria-label="{e(S_["co_h"])}"><button class="btn" type="submit">{e(S_["co_btn"])}</button></form></div>''')
    return out_


def build_incident(ed, x, items, alts):
    L, f = ed.L, ed.file(f"incident/{x['id']}.html")
    p = depth_prefix(f)
    rel = [r for r in items if r["id"] != x["id"] and (r["sector"] == x["sector"] or r["country"] == x["country"])][:5]
    imp = [L["impact"][i] for i in impact_idx(x)]
    rec = (big(x["records"], ed) + (f" ({e(x.get('records_basis'))})" if x.get("records_basis") else "")) if x.get("records") else L["undisclosed"]
    title = L["inc_title_outage" if x["type"] == "outage" else "inc_title_breach" if x["type"] in ("data_breach", "extortion") else "inc_title"].format(org=x.get("org") or x["title"], month=ed.date(x["date"], "MMMM y"))
    if len(title) > 65 and ": " in title:  # keep the search words, drop the tail
        title = title.split(": ")[0] + (" – " + L.get("what_to_do_short", "") if L.get("what_to_do_short") and len(title.split(": ")[0]) < 50 else "")
    desc = x["summary"][:155].rsplit(" ", 1)[0] + "…"
    page_url = pretty(ed.url(f"incident/{x['id']}.html"))
    org_name = x.get("org") or x["title"]
    todo = (x.get("advice") or []) + imp
    graph = [
        {"@type": "Article", "headline": x["title"][:110], "inLanguage": ed.lang, "description": desc,
         "datePublished": x.get("first_seen", x["date"]), "dateModified": x.get("updated", x["date"]),
         "author": {"@id": f"{BASE}/#org"}, "publisher": {"@id": f"{BASE}/#org"}, "image": f"{BASE}/assets/og.png",
         "mainEntityOfPage": page_url, "about": {"@type": "Organization", "name": org_name}},
        {"@type": "BreadcrumbList", "itemListElement": [
            {"@type": "ListItem", "position": 1, "name": BRAND, "item": pretty(ed.url(""))},
            {"@type": "ListItem", "position": 2, "name": L["incs_title"], "item": pretty(ed.url("incidents.html"))},
            {"@type": "ListItem", "position": 3, "name": x["title"][:110], "item": page_url}]},
        {"@type": "FAQPage", "mainEntity": [
            {"@type": "Question", "name": L["faq"][0].format(org=org_name), "acceptedAnswer": {"@type": "Answer", "text": x["summary"]}},
            {"@type": "Question", "name": L["faq"][1], "acceptedAnswer": {"@type": "Answer", "text": ", ".join(x.get("data_types") or []) or L["undisclosed"]}}]
            + ([{"@type": "Question", "name": L["faq"][2], "acceptedAnswer": {"@type": "Answer", "text": " ".join(todo)}}] if todo else [])}]
    ld = json.dumps({"@context": "https://schema.org", "@graph": graph}, ensure_ascii=False).replace("</", "<\\/")
    land = []
    if x["country"] in LAND[ed.lang]["country"]: land.append(f'<a href="../country/{slug(x["country"])}.html">{e(ed.country(x["country"]))}</a>')
    if slug(x["sector"]) in LAND[ed.lang]["sector"]: land.append(f'<a href="../sector/{slug(x["sector"])}.html">{e(ed.sector(x["sector"]))}</a>')
    if slug(x.get("org") or "") in LAND[ed.lang]["company"]: land.append(f'<a href="../company/{slug(x["org"])}.html">{e(x["org"])}</a>')
    stay = stay_blocks(ed, x, p)
    stay_ck = stay[0] if stay and "stay-ck" in stay[0] else ""
    stay_rest = "".join(b for b in stay if b is not stay_ck)
    body = f"""<main class="wrap article">
<p class="crumbs"><a href="../incidents.html">{e(L['nav_all'])}</a> › {' › '.join(land) if land else e(x.get('org'))}</p>
<h1>{e(x['title'])}</h1>
<p class="inc-top"><span class="badge {e(x['status'])}">{e(L['status'][x['status']])}</span> {e(L['status_long'][x['status']])} · {e(L['certainty'])} {int(x['confidence'])}/100 · {e(L['reported_on'])} {e(ed.date(x['date']))}{(' · ' + e(L['last_checked']) + ' ' + e(ed.date(x.get('checked') or x['updated']))) if (x.get('checked') or x.get('updated')) else ''}</p>
<div class="ad ad-wide" data-slot="top"></div>
<dl class="factbox"><dt>{e(L['f_org'])}</dt><dd>{e(x.get('org'))}</dd><dt>{e(L['f_country'])}</dt><dd>{e(ed.country(x['country']))}</dd>
<dt>{e(L['f_sector'])}</dt><dd>{e(ed.sector(x['sector']))}</dd><dt>{e(L['f_kind'])}</dt><dd>{e(L['type'].get(x['type'], x['type']))}</dd>
<dt>{e(L['f_affected'])}</dt><dd>{rec}</dd><dt>{e(L['f_data'])}</dt><dd>{e(', '.join(x.get('data_types') or []) or L['undisclosed'])}</dd>
{f"<dt>{e(L['f_actor'])}</dt><dd>{e(x['actor'])}</dd>" if x.get('actor') else ''}</dl>
<h2>{e(L['happened'])}</h2><p>{e(x['summary'])}</p>{f"<p class='hint'>{e(x['status_note'])}</p>" if x.get('status_note') else ''}
{('<div class="todo"><h2>' + e(L['means']) + '</h2><ul>' + ''.join(f'<li>{e(s)}</li>' for s in imp) + '</ul></div>') if imp else ''}
{('<div class="todo"><h2>' + e(L['todo']) + '</h2><ul>' + ''.join(f'<li>{e(s)}</li>' for s in x['advice']) + '</ul></div>') if x.get('advice') else ''}
{stay_ck}
{('<div class="todo hibp"><h2>' + e(L['hibp_h']) + '</h2><p>' + e(L['hibp_p']) + '</p><a class="btn" href="https://haveibeenpwned.com/breach/' + quote(x['hibp']) + '" target="_blank" rel="noopener">' + e(L['hibp_btn']) + '</a></div>') if x.get('hibp') else ''}
{('<h2>' + e(L['updates']) + '</h2><ol class="timeline">' + ''.join(f"<li><b>{e(ed.date(h['date']))}</b> {e(h['change'])}" + (f' <a href="{e(h["source"])}" target="_blank" rel="noopener nofollow">{e(L["h_source"])}</a>' if h.get('source') else '') + '</li>' for h in sorted(x['history'], key=lambda h: h['date'], reverse=True)) + '</ol>') if x.get('history') else ''}
{stay_rest}
<h2>{e(L['sources'])}</h2><ul>{''.join(f'<li><a href="{e(s["url"])}" target="_blank" rel="noopener nofollow">{e(s["name"])}</a></li>' for s in x['sources'])}</ul>
<p class="note">{e(L['note'].format(brand=BRAND))} <a href="../contact.html">{e(L['mistake'])}</a></p>
{share(ed, ed.url(f"incident/{x['id']}.html"), x['title'])}
{scorecard(ed, x.get('org'), [r for r in items if r.get('org') == x.get('org')], p) if x.get('org') else ''}
<div id="aff-slot" data-aff="{','.join(aff_kinds(x))}"></div>
<div class="ad ad-wide" data-slot="mid"></div>
{('<h2>' + e(L['related']) + '</h2><ul class="related">' + ''.join(f'<li><a href="{e(r["id"]) + ".html" if r.get("tr", True) else p + EN_ROOT + "incident/" + e(r["id"]) + ".html"}">{e(r["title"])}</a> <span class="hint">{e(ed.date(r["date"]))}</span></li>' for r in rel) + '</ul>') if rel else ''}
</main>"""
    weak = x["status"] in ("claimed", "unverified") and len(x.get("sources") or []) < 2
    robots = '<meta name="robots" content="noindex,follow">' if weak else ""
    out(f, head(ed, f, title, desc, alts, "article", robots + f'<script type="application/ld+json">{ld}</script>') + header(ed, f, alts) + body + footer(ed, f) + "</body></html>")


def build_landing(ed, kind, key, name, lst, alts):
    L, f = ed.L, ed.file(f"{kind}/{key}.html")
    p = depth_prefix(f)
    h = L[f"{kind}_h"].format(x=name)
    intro = L[f"{kind}_p"].format(x=name)
    stats = tally(lst, lambda x: x["status"])
    body = f"""<main class="wrap article wide"><p class="crumbs"><a href="../incidents.html">{e(L['nav_all'])}</a></p>
<h1>{e(h)}</h1><p>{e(intro)}</p>
{summary_block(ed, f"{kind}:{key}")}
<p class="hint">{len(lst)} · {' · '.join(f'{e(L["status"][k])}: {n}' for k, n in stats)}</p>
{scorecard(ed, name, lst, p) if kind == 'company' else ''}{report(ed, lst) if kind == 'month' else ''}
<div class="ad ad-wide" data-slot="top"></div>
<div class="incidents">{''.join(card(ed, x, p) for x in lst)}</div>
<div class="ad ad-wide" data-slot="mid"></div></main>"""
    out(f, head(ed, f, f"{h} | {BRAND}", intro, alts) + header(ed, f, alts) + body + footer(ed, f) + "</body></html>")


def summary_block(ed, key):
    x = SUMMARIES.get(key.lower())
    if not x:
        return ""
    t = mem_text(ed.lang, x["text"])
    if not t:
        return ""
    return (f'<div class="summary"><h2>{e(ed.L["sum_h"])}</h2>' + "".join(f"<p>{e(par)}</p>" for par in t.split("\n\n"))
            + f'<p class="hint">{e(ed.L["sum_note"].format(d=ed.date(x["updated"])))}</p></div>')


def build_static(ed, name, h, body_html, alts):
    f = ed.file(f"{name}.html")
    p = depth_prefix(f)
    body = f'<main class="wrap article"><h1>{e(h)}</h1>{body_html.format(brand=e(BRAND), contact=p + ed.root + "contact.html", imprint=p + lroot(ed) + "impressum.html")}</main>'
    out(f, head(ed, f, f"{h} | {BRAND}", h, alts) + header(ed, f, alts) + body + footer(ed, f) + "</body></html>")



# ---------- shared blocks ----------
def share(ed, url, title):
    L = ed.L
    u, t = quote(url, safe=""), quote(title, safe="")
    return (f'<div class="share"><b>{e(L["share_h"])}:</b> '
            f'<a href="https://wa.me/?text={t}%20{u}" target="_blank" rel="noopener">WhatsApp</a>'
            f'<a href="https://www.facebook.com/sharer/sharer.php?u={u}" target="_blank" rel="noopener">Facebook</a>'
            f'<a href="https://twitter.com/intent/tweet?text={t}&amp;url={u}" target="_blank" rel="noopener">X</a>'
            f'<a href="https://www.linkedin.com/sharing/share-offsite/?url={u}" target="_blank" rel="noopener">LinkedIn</a>'
            f'<button type="button" class="copy" data-url="{e(url)}" data-done="{e(L["copied"])}">{e(L["copy"])}</button></div>')


def aff_kinds(x):
    idx = impact_idx(x)
    k = []
    if 0 in idx or 4 in idx:
        k.append("password")
    if 1 in idx or 2 in idx or 3 in idx:
        k.append("identity")
    return k


def scorecard(ed, org, lst, p):
    L = ed.L
    if not org or not lst:
        return ""
    lst = sorted(lst, key=lambda x: x["date"], reverse=True)
    rec = sum(x.get("records") or 0 for x in lst if re.search("confirmed|verified", x.get("records_basis") or "", re.I))
    st = tally(lst, lambda x: x["status"])
    return f"""<div class="scorecard"><h2>{e(L['sc_h'].format(x=org))}</h2><div class="sc-grid">
<div><span class="num">{len(lst)}</span><span class="lbl">{e(L['sc_incidents'])}</span></div>
<div><span class="num">{e(ed.date(lst[0]['date']))}</span><span class="lbl">{e(L['sc_last'])}</span></div>
<div><span class="num">{big(rec, ed) if rec else '–'}</span><span class="lbl">{e(L['sc_records'])}</span></div>
<div><span class="num small">{' · '.join(f"{e(L['status'][k])} {n}" for k, n in st)}</span><span class="lbl">{e(L['sc_labels'])}</span></div></div></div>"""


def report(ed, lst):
    L = ed.L
    conf = [x for x in lst if x["status"] in ("confirmed", "resolved")]
    rec = sum(x.get("records") or 0 for x in lst if re.search("confirmed|verified", x.get("records_basis") or "", re.I))
    top = sorted([x for x in lst if x.get("records")], key=lambda x: -x["records"])[:5]
    return f"""<div class="scorecard"><div class="sc-grid">
<div><span class="num">{len(lst)}</span><span class="lbl">{e(L['rep_total'])}</span></div>
<div><span class="num">{len(conf)}</span><span class="lbl">{e(L['rep_confirmed'])}</span></div>
<div><span class="num">{big(rec, ed) if rec else '–'}</span><span class="lbl">{e(L['rep_records'])}</span></div></div>
<div class="rep-cols"><div><h3>{e(L['rep_types'])}</h3><ol class="bars alt">{bars([(L['type'].get(k, k), n) for k, n in tally(lst, lambda x: x['type'])[:6]])}</ol></div>
<div><h3>{e(L['rep_biggest'])}</h3><ol class="bars">{bars([(x.get('org') or x['title'], x['records']) for x in top])}</ol></div></div></div>"""


def page(ed, rel, title, desc, alts, body, extra_head="", scripts="", tool="", noindex=False):
    f = ed.file(rel)
    if noindex:
        extra_head += '<meta name="robots" content="noindex,follow">'
    h = head(ed, f, title, desc, alts, extra=extra_head)
    if tool:
        h = h.replace("<body ", f'<body data-tool="{tool}" ', 1)
    out(f, h + header(ed, f, alts) + body + footer(ed, f) + scripts + "</body></html>")
    return f


def i18n_js(ed, keys):
    js = {k: ed.L[k] for k in keys}
    return data_block("I18N", js)


# ---------- tools ----------
def build_tools(ed, alts_for):
    L = ed.L
    pfx = lambda rel: depth_prefix(ed.file(rel))
    f = "tools/scam-check.html"
    P_ = pfx(f)
    help_html = "".join(
        f'<details class="hp-item" data-k="{k}"><summary>{e(v["t"])}</summary><ol>' + "".join(f"<li>{e(x)}</li>" for x in v["steps"]) + "</ol></details>"
        for k, v in L["hp_s"].items())
    body = f"""<main class="wrap article"><h1>{e(L['ck_title'])}</h1><p>{e(L['ck_intro'])}</p>
<div class="ck-box">
<textarea id="ck-text" rows="7" placeholder="{e(L['ck_ph'])}"></textarea>
<div class="ck-row"><label class="btn sec" for="ck-img">📷 {e(L['ck_img_btn'])}</label><input type="file" id="ck-img" accept="image/*" hidden><span id="ck-ocr" class="hint" aria-live="polite"></span></div>
<p class="hint">{e(L['ck_img_note'])}</p>
<details class="ck-more"><summary>{e(L['ck_sender_sum'])}</summary><input type="text" id="ck-sender" autocomplete="off" placeholder="{e(L['ck_sender_ph'])}"><p class="hint">{e(L['ck_sender_hint'])}</p></details>
<p><button id="ck-btn" class="btn">{e(L['ck_btn'])}</button> <span class="hint">{e(L['ck_privacy'])}</span></p>
</div>
<div id="ck-result" aria-live="polite"></div><div id="ck-links-online" aria-live="polite"></div><div id="ck-fb" class="ck-fb" hidden></div>
<section id="ai" class="ai-box" hidden><h2>{e(L['ai_h'])}</h2><p id="ai-p">{e(L['ai_p'])}</p>
<label for="ai-email"><b id="ai-email-l">{e(L['ai_email'])}</b></label><input type="email" id="ai-email" autocomplete="email" placeholder="{EMAIL_PH.get(ed.lang, EMAIL_PH['en'])}">
<label class="check" id="ai-img-row" hidden><input type="checkbox" id="ai-img" checked> {e(L['ai_img'])}</label>
<label class="check"><input type="checkbox" id="ai-consent"> <span><span id="ai-consent-t">{e(L['ai_consent'].replace('{b}', BRAND))}</span> <a href="{P_}{lroot(ed)}privacy.html">{e(L['privacy'])}</a> · <a href="{P_}{lroot(ed)}terms.html">{e(L['ai_terms'])}</a></span></label>
<div id="ai-ts"></div><p class="ai-free" hidden><button type="button" class="btn" id="ai-free"></button> <span class="hint" id="ai-left"></span></p>
<div class="ai-buy"><button type="button" class="btn" data-pack="1" id="ai-buy1"></button><button type="button" class="btn sec" data-pack="5" id="ai-buy5"></button></div>
<p class="hint" id="ai-pack-note"></p>
<details class="ck-more ai-code-box"><summary>{e(L['ai_code_sum'])}</summary><div class="ai-code"><input type="text" id="ai-code" autocomplete="off" placeholder="{e(L['ai_code_ph'])}"><button type="button" class="btn sec" id="ai-redeem">{e(L['ai_code_btn'])}</button></div></details>
<p id="ai-msg" class="hint" aria-live="polite"></p><div id="ai-result" aria-live="polite"></div></section>
<div class="ad ad-wide" data-slot="top"></div>
<section id="help" class="card hp"><h2>{e(L['hp_h'])}</h2><p>{e(L['hp_intro'])}</p>{help_html}
<div class="hp-report"><h3>{e(L['hp_report_h'])}</h3><label>{e(L['hp_country'])} <select id="hp-country"></select></label><ul id="hp-links"></ul></div></section>
<p><a href="{P_}{ed.root}guides/">{e(L['nav_guides'])} →</a></p></main>"""
    keys = ["ck_none", "ck_found", "ck_high", "ck_mid", "ck_low", "ck_brand", "sig", "ck_marks", "ck_links_h", "ck_link_ok", "ck_link_unknown",
            "ck_alert_h", "ck_good_h", "lk", "si", "pos", "ck_img_loading", "ck_img_done", "ck_img_fail", "hp_police", "hp_none",
            "ai_buy1", "ai_buy5", "ai_pack_note", "ai_need_text", "ai_need_email", "ai_need_consent", "ai_redirect", "ai_wait", "ai_wait_pay", "ai_err", "ai_bot", "ai_err_free",
            "ai_code_bad", "ai_res_h", "ai_free_p", "ai_free_btn", "ai_email_opt", "ai_limit", "ai_busy", "ai_left_today", "ai_consent_free", "ai_conf", "ai_flags", "ai_good", "ai_todo", "ai_disclaimer", "ai_code_issued", "ai_left", "ai_emailed", "ai_v", "lc_checking", "lc_threat", "lc_new", "lc_newish", "lc_ok", "lc_up", "lc_note", "fb_q", "fb_scam", "fb_legit", "fb_thanks", "t_threat"]
    page(ed, f, f"{L['ck_title']} | {BRAND}", L["ck_intro"], alts_for(f), body, tool="scam",
         scripts=i18n_js(ed, keys) + data_block("CNAMES", {c: ed.country(c) for c in ["CH", "DE", "AT", "FR", "IT", "ES", "GB", "IE", "NL", "US", "CA", "AU", "NZ"]}) + f'<script src="{P_}assets/scamcore.js?v={_v("scamcore.js")}"></script><script src="{P_}assets/tools.js?v={_v("tools.js")}"></script>')
    f = "tools/risk-check.html"
    body = f"""<main class="wrap article"><h1>{e(L['rk_title'])}</h1><p>{e(L['rk_intro'])}</p>
<div id="rk-picker" class="picker"><input type="search" placeholder="{e(L['rk_ph'])}" autocomplete="off"><div class="sug"></div><div class="chips"></div></div>
<div id="rk-popular" class="recent-chips"></div><p><button id="rk-clear" class="chip">{e(L['rk_clear'])}</button></p>
<div id="rk-result" aria-live="polite"></div><div class="ad ad-wide" data-slot="top"></div></main>"""
    page(ed, f, f"{L['rk_title']} | {BRAND}", L["rk_intro"], alts_for(f), body, tool="risk",
         scripts=i18n_js(ed, ["rk_none", "rk_found", "rk_todo", "rk_suggest", "rk_tasks"]) + f'<script src="{pfx(f)}assets/tools.js?v={_v("tools.js")}"></script>')
    f = "alerts.html"
    body = f"""<main class="wrap article"><h1>{e(L['al_title'])}</h1><p>{e(L['al_intro'])}</p>
{'' if newsletter_on() else f'<p class="verdict low">{e(L["al_soon"])}</p>'}
<form id="al-form" method="post" target="_blank" class="alerts-form">
<label><b>{e(L['al_pick'])}</b></label>
<div id="al-picker" class="picker"><input type="search" placeholder="{e(L['al_ph'])}" autocomplete="off"><div class="sug"></div><div class="chips"></div></div>
<p class="hint">{e(L['al_hint'])}</p>
<label class="check"><input type="checkbox" id="al-major"> {e(L['al_any'])}</label>
<label class="check"><input type="checkbox" id="al-weekly" checked> {e(L['al_weekly'])}</label>
<label for="al-email"><b>{e(L['al_email'])}</b></label><input type="email" id="al-email" name="email" required placeholder="{EMAIL_PH.get(ed.lang, EMAIL_PH['en'])}">
<button type="submit" class="btn"{'' if newsletter_on() else ' disabled'}>{e(L['al_btn'])}</button><p class="hint">{e(L['al_note'])}</p><p id="al-msg" class="hint" aria-live="polite"></p></form></main>"""
    page(ed, f, f"{L['al_title']} | {BRAND}", L["al_intro"], alts_for(f), body, tool="alerts",
         scripts=i18n_js(ed, ["al_soon", "al_need", "al_add"]) + f'<script src="{depth_prefix(ed.file(f))}assets/tools.js?v={_v("tools.js")}"></script>')
    return ["tools/scam-check.html", "tools/risk-check.html", "alerts.html"]




# ---------- guides ----------
def loc_guide(g, lang):
    if lang == "en":
        return dict(g, tr=True)
    mem = TRMEM.setdefault(lang, json.loads((CONTENT / "translations" / f"{lang}.json").read_text()) if (CONTENT / "translations" / f"{lang}.json").exists() else {})
    strs = [g["title"], g["description"]] + [sec["h"] for sec in g["sections"]] + [t for sec in g["sections"] for t in sec.get("p", []) + sec.get("list", [])]
    if not all(t in mem for t in strs):
        return None
    tr = lambda t: mem[t]
    return {"slug": g["slug"], "tr": True, "title": tr(g["title"]), "description": tr(g["description"]),
            "sections": [{"h": tr(sec["h"]), "p": [tr(t) for t in sec.get("p", [])], "list": [tr(t) for t in sec.get("list", [])]} for sec in g["sections"]]}


def build_guides(ed, guides, all_guides, alts_for, urls):
    L = ed.L
    for g in guides:
        f = f"guides/{g['slug']}.html"
        langs = [l for l in LANGS if g["slug"] in all_guides[l]]
        a = alts_for(f, langs)
        secs = "".join(f"<h2>{e(sec['h'])}</h2>" + "".join(f"<p>{e(t)}</p>" for t in sec.get("p", [])) + (("<ul>" + "".join(f"<li>{e(t)}</li>" for t in sec['list']) + "</ul>") if sec.get("list") else "") for sec in g["sections"])
        others = "".join(f'<li><a href="{e(o["slug"])}.html">{e(o["title"])}</a></li>' for o in guides if o["slug"] != g["slug"])
        ld = json.dumps({"@context": "https://schema.org", "@type": "Article", "headline": g["title"], "inLanguage": ed.lang, "author": {"@type": "Organization", "name": BRAND}}, ensure_ascii=False)
        body = f"""<main class="wrap article"><p class="crumbs"><a href="./">{e(L['guides_h'])}</a></p><h1>{e(g['title'])}</h1><p class="lead">{e(g['description'])}</p>
<div class="ad ad-wide" data-slot="top"></div>{secs}
{share(ed, ed.url(f), g['title'])}<div id="aff-slot" data-aff="password,identity"></div><div class="ad ad-wide" data-slot="mid"></div>
<h2>{e(L['more_guides'])}</h2><ul class="related">{others}</ul></main>"""
        page(ed, f, f"{g['title']} | {BRAND}", g["description"], a, body, extra_head=f'<script type="application/ld+json">{ld}</script>')
        urls.append((ed.url(f), TODAY.isoformat(), a))
    f = "guides/index.html"
    a = alts_for("guides/", LANGS)
    mine = {g["slug"] for g in guides}
    rest = [g for g in GUIDES_EN if g["slug"] not in mine]
    pf = depth_prefix(ed.file(f))
    body = f"""<main class="wrap article"><h1>{e(L['guides_h'])}</h1><p>{e(L['guides_p'])}</p>
<div class="guide-grid">{''.join(f'<a class="guide-card" href="{e(g["slug"])}.html"><b>{e(g["title"])}</b><span>{e(g["description"])}</span></a>' for g in guides)}{''.join(f'<a class="guide-card" href="{pf}{EN_ROOT}guides/{e(g["slug"])}.html" hreflang="en"><b>{e(g["title"])}</b><span>{e(g["description"])} (English)</span></a>' for g in rest)}</div></main>"""
    page(ed, f, f"{L['guides_h']} | {BRAND}", L["guides_p"], a, body)
    urls.append((ed.url("guides/"), TODAY.isoformat(), a))


# ---------- weekly briefings ----------
def week_key(iso):
    y, w, _ = dt.date.fromisoformat(iso).isocalendar()
    return f"{y}-W{w:02d}"


def build_weekly(ed, items, scams, alts_for, urls, min_items=3, keep=26):
    L = ed.L
    weeks = {}
    for x in items:
        weeks.setdefault(week_key(x["date"]), []).append(x)
    keys = [k for k in sorted(weeks, reverse=True) if len(weeks[k]) >= min_items][:keep]
    for k in keys:
        f = f"weekly/{k}.html"
        p = depth_prefix(ed.file(f))
        y, w = k.split("-W")
        monday = dt.date.fromisocalendar(int(y), int(w), 1)
        label = L["week_of"].format(d=ed.date(monday.isoformat(), "d MMMM y"))
        lst = sorted(weeks[k], key=lambda x: (x["date"], x["confidence"]), reverse=True)
        sc = [s for s in scams if week_key(s["date"]) == k]
        a = alts_for(f, LANGS)
        body = f"""<main class="wrap article wide"><p class="crumbs"><a href="./">{e(L['weekly_label'])}</a></p>
<h1>{e(L['weekly_h'].format(x=label))}</h1>{('<p class="lead">' + e(mem_text(ed.lang, WEEK_INTRO[k]['text'])) + '</p>') if k in WEEK_INTRO and mem_text(ed.lang, WEEK_INTRO[k]['text']) else '<p>' + e(L['weekly_p']) + '</p>'}{report(ed, lst)}
{('<h2>' + e(L['scams_h']) + '</h2><div class="scams">' + ''.join(scam_card(ed, s_, p) for s_ in sc) + '</div>') if sc else ''}
<div class="ad ad-wide" data-slot="top"></div><h2>{e(L['inc_h'])}</h2><div class="incidents">{''.join(card(ed, x, p) for x in lst)}</div>
{share(ed, ed.url(f), L['weekly_h'].format(x=label))}<p><a class="btn" href="../alerts.html">{e(L['t_alerts'])}</a></p></main>"""
        # Weekly pages repeat incidents already on the month pages: useful for readers and the e-mail
        # archive, but kept out of search engines so they don't count as duplicate pages.
        ni = True
        page(ed, f, f"{L['weekly_h'].format(x=label)} | {BRAND}", L["weekly_p"], a, body, noindex=ni)
        if not ni:
            urls.append((ed.url(f), lst[0]["date"], a))
    f = "weekly/index.html"
    a = alts_for("weekly/", LANGS)
    body = f"""<main class="wrap article"><h1>{e(L['weekly_label'])}</h1><p>{e(L['weekly_p'])}</p><ul class="status-list">
{''.join(f'<li><a href="{k}.html">{e(L["week_of"].format(d=ed.date(dt.date.fromisocalendar(int(k[:4]), int(k[6:]), 1).isoformat(), "d MMMM y")))}</a> <span class="hint">{len(weeks[k])}</span></li>' for k in keys)}</ul>
<p><a class="btn" href="../alerts.html">{e(L['t_alerts'])}</a></p></main>"""
    page(ed, f, f"{L['weekly_label']} | {BRAND}", L["weekly_p"], a, body)
    urls.append((ed.url("weekly/"), TODAY.isoformat(), a))
    return keys

LAND = {}
GUIDES_EN = []


def _load(name, key="items"):
    f = CONTENT / name
    return json.loads(f.read_text()).get(key, []) if f.exists() else []


# Short written summaries for month/country/sector/company pages, keyed "month:2026-12", "country:ch" …
SUMMARIES = {x["key"].lower(): x for x in _load("summaries.json")}
# Plain-language introduction for each weekly briefing, keyed by ISO week "2026-W51"
WEEK_INTRO = {x["week"]: x for x in _load("weekly_intro.json")}


def mem_text(lang, text):
    """Translated text if the translation memory has it, else None (so English isn't mixed into other editions)."""
    if lang == "en":
        return text
    m = TRMEM.setdefault(lang, json.loads((CONTENT / "translations" / f"{lang}.json").read_text()) if (CONTENT / "translations" / f"{lang}.json").exists() else {})
    return m.get(text)


def main():
    inc = json.loads((CONTENT / "incidents.json").read_text())["items"]
    scams_all = json.loads((CONTENT / "scams.json").read_text())["items"] if (CONTENT / "scams.json").exists() else []
    inc.sort(key=lambda x: (x["date"], x["confidence"]), reverse=True)
    guides_src = json.loads((CONTENT / "guides.json").read_text())["items"] if (CONTENT / "guides.json").exists() else []
    scams_all = [s for s in scams_all if days(s) <= 60]
    scams_all.sort(key=lambda s: s["date"], reverse=True)
    eds = {l: Ed(l) for l in LANGS}
    items = {l: [y for x in inc if (y := localize(x, l))] for l in LANGS}
    scams = {l: [y for s in scams_all if (y := localize(s, l))] for l in LANGS}
    ids = {l: {x["id"] for x in items[l]} for l in LANGS}
    trd = {l: {x["id"] for x in items[l] if x["tr"]} for l in LANGS}
    for l in LANGS:
        for s in scams[l]:
            s["_has_related"] = s.get("related") in trd[l]

    # Landing pages: only where an edition has enough incidents (picky on purpose)
    # Non-English landing pages only count translated incidents, so no page is mostly English.
    pool = {l: (items[l] if l == "en" else [x for x in items[l] if x["tr"]]) for l in LANGS}
    for l in LANGS:
        ed = eds[l]
        c = {k: n for k, n in tally(pool[l], lambda x: x["country"]) if n >= MIN["country"]}
        s = {k: n for k, n in tally(pool[l], lambda x: slug(x["sector"])) if n >= MIN["sector"]}
        o = {k: n for k, n in tally([x for x in pool[l] if x.get("org")], lambda x: slug(x["org"])) if n >= MIN["company"]}
        mo = {k: n for k, n in tally(pool[l], lambda x: x["date"][:7]) if n >= MIN.get("month", 5)}
        LAND[l] = {"country": c, "sector": s, "company": o, "month": dict(sorted(mo.items(), reverse=True))}

    def alts_for(rel, langs):
        return {l: eds[l].url(rel) for l in langs}

    guides = {l: [g for g in (loc_guide(x, l) for x in guides_src) if g] for l in LANGS}
    GUIDES_EN[:] = guides["en"]
    all_guides = {l: {g["slug"] for g in guides[l]} for l in LANGS}

    urls = []
    for l, ed in eds.items():
        # landing lists for home "browse" box
        lk = {
            "month": [(k, ed.date(k + "-01", "MMMM y")) for k in LAND[l]["month"]],
            "country": [(slug(k), ed.country(k)) for k in LAND[l]["country"]],
            "sector": [(k, ed.sector(next(x["sector"] for x in pool[l] if slug(x["sector"]) == k))) for k in LAND[l]["sector"]],
            "company": [(k, next(x["org"] for x in pool[l] if slug(x.get("org") or "") == k)) for k in LAND[l]["company"]],
        }
        home_alts = alts_for("", LANGS)
        build_home(ed, items[l], scams[l], home_alts, lk, guides[l])
        for rel, fn in (("check.html", lambda a: build_check(ed, items[l], a)), ("incidents.html", lambda a: build_incidents_page(ed, items[l], a, lk)), ("warnings.html", lambda a: build_warnings(ed, scams[l], a)), ("map.html", lambda a: build_map(ed, items[l], a))):
            fn(alts_for(rel, LANGS))
            urls.append((ed.url(rel), TODAY.isoformat(), alts_for(rel, LANGS)))
        for rel in build_tools(ed, lambda r: alts_for(r, LANGS)):
            urls.append((ed.url(rel), TODAY.isoformat(), alts_for(rel, LANGS)))
        build_guides(ed, guides[l], all_guides, alts_for, urls)
        build_weekly(ed, items[l], scams[l], alts_for, urls)
        urls.append((ed.url(), TODAY.isoformat(), home_alts))
        GUIDE_TITLES[l] = {g["slug"]: g["title"] for g in guides[l]}
        for x in items[l]:
            if not x["tr"]:
                continue  # shown in English on lists; links to the English page
            langs = [m for m in LANGS if x["id"] in trd[m]]
            a = alts_for(f"incident/{x['id']}.html", langs)
            build_incident(ed, x, items[l], a)
            if not (x["status"] in ("claimed", "unverified") and len(x.get("sources") or []) < 2):
                urls.append((ed.url(f"incident/{x['id']}.html"), x.get("updated", x["date"]), a))
        for kind, keyfn in (("month", lambda x: x["date"][:7]), ("country", lambda x: x["country"]), ("sector", lambda x: slug(x["sector"])), ("company", lambda x: slug(x.get("org") or ""))):
            for k in LAND[l][kind]:
                lst = [x for x in pool[l] if keyfn(x) == k]
                key = slug(k)
                name = ed.country(k) if kind == "country" else ed.sector(lst[0]["sector"]) if kind == "sector" else ed.date(k + "-01", "MMMM y") if kind == "month" else lst[0]["org"]
                langs = [m for m in LANGS if k in LAND[m][kind]]
                a = alts_for(f"{kind}/{key}.html", langs)
                build_landing(ed, kind, key, name, lst, a)
                urls.append((ed.url(f"{kind}/{key}.html"), lst[0]["date"], a))
        for name in ("about", "contact"):
            a = alts_for(f"{name}.html", LANGS)
            build_static(ed, name, ed.L[f"{name}_h"].format(brand=BRAND), ed.L[f"{name}_body"], a)
            urls.append((ed.url(f"{name}.html"), TODAY.isoformat(), a))
        if l in LEGAL:
            for name, (h, body_html) in LEGAL[l].items():
                f_ = ed.file(f"{name}.html")
                pre = depth_prefix(f_)
                out(f_, head(ed, f_, f"{h} | {BRAND}", h, alts_for(f"{name}.html", list(LEGAL))) + header(ed, f_, alts_for(f"{name}.html", list(LEGAL)))
                    + f'<main class="wrap article legal"><h1>{e(h)}</h1>{body_html}</main>' + footer(ed, f_) + "</body></html>")
        out(f"data/scams.{l}.json", json.dumps({"items": scams[l]}, ensure_ascii=False, separators=(",", ":")))

    # 404 (GitHub Pages serves /404.html for every missing page)
    ed = eds[MAIN_LANG]
    nf = f'<main class="wrap article"><h1>{e(ed.L["nf_h"])}</h1><p>{e(ed.L["nf_p"])}</p><ul>' + "".join(
        f'<li><a href="/{LANGS[l]["path"] + "/" if LANGS[l]["path"] else ""}">{e(T[l]["nf_home"])}</a> ({LANGS[l]["name"]})</li>' for l in LANGS) + "</ul></main>"
    out("404.html", head(ed, "404.html", f"404 | {BRAND}", ed.L["nf_h"], {}).replace('href="assets/', 'href="/assets/').replace('src="assets/', 'src="/assets/') + nf + "</body></html>")

    sm = ['<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">']
    for u, d, a in urls:
        if any(u.startswith(f"{BASE}/{l}/") for l in HIDDEN_LANGS):
            continue
        a = {l: v for l, v in a.items() if l not in HIDDEN_LANGS}
        sm.append(f"<url><loc>{e(pretty(u))}</loc><lastmod>{d}</lastmod>" + "".join(f'<xhtml:link rel="alternate" hreflang="{l}" href="{e(pretty(v))}"/>' for l, v in a.items()) + "</url>")
    sm.append("</urlset>\n")
    out("sitemap.xml", "\n".join(sm))
    build_feeds(eds, items, scams)
    out("robots.txt", f"User-agent: *\nAllow: /\nDisallow: /data/\n\nSitemap: {BASE}/sitemap.xml\n")
    # llms.txt: short guide for AI assistants and answer engines (what the site is, where the main pages are)
    de = eds["de"]
    ch = [x for x in items["de"] if x["country"] == "CH"][:15]
    out("llms.txt", f"""# {BRAND}

> {de.L['h_lead']} Main language German (Switzerland); English edition under /en/. Every case is labelled confirmed, reported, claimed, unverified or denied, with sources. Claims by criminal groups are reported as claims; leaked data is never published.

## Main pages
- [Start]({BASE}/): what the site is and what you can do
- [Check a message]({BASE}/tools/scam-check): free scam check for SMS, e-mail and WhatsApp
- [Check a company]({BASE}/check): was a company hacked, which data, what to do
- [Current scam warnings]({BASE}/warnings)
- [All incidents]({BASE}/incidents): Switzerland first, since January 2026
- [Map]({BASE}/map)
- [Guides]({BASE}/guides/)
- [English edition]({BASE}/en/)

## Latest cases in Switzerland
""" + "\n".join(f"- [{x['title']}]({BASE}/incident/{x['id']}): {x['date']}" for x in ch) + f"""

## More
- [Sitemap]({BASE}/sitemap.xml)
- [About and methodology]({BASE}/about)
""")
    out("_redirects", "/admin https://ai.cyber-warning.ch/admin 302\n" + retired_redirects())
    out("_headers", """/*
  """ + csp_header() + """
  Strict-Transport-Security: max-age=31536000; includeSubDomains
  X-Content-Type-Options: nosniff
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=()
  X-Frame-Options: SAMEORIGIN

/assets/*
  Cache-Control: public, max-age=604800

/data/*
  Cache-Control: public, max-age=300
  X-Robots-Tag: noindex
""")
    for _n in ("brands", "report_links"):
        if (CONTENT / f"{_n}.json").exists():
            out(f"data/{_n}.json", json.dumps(json.loads((CONTENT / f"{_n}.json").read_text()), ensure_ascii=False, separators=(",", ":")))
    out("data/meta.json", json.dumps({"updated": NOW.isoformat()}))

    # remove pages for incidents/landings that no longer exist
    keep = set(GENERATED)
    for l in LANGS:
        root = SITE / (LANGS[l]["path"] or ".")
        for sub in ("incident", "country", "sector", "company", "month", "guides", "status", "weekly", "tools"):
            for fpath in (root / sub).glob("*.html"):
                if fpath.resolve() not in {k.resolve() for k in keep}:
                    fpath.unlink()
    print(f"[update] built {len(urls)} pages: " + ", ".join(f"{l}={len(items[l])} incidents" for l in LANGS)
          + " | landing pages: " + ", ".join(f"{l}:{sum(len(v) for v in LAND[l].values())}" for l in LANGS))


if __name__ == "__main__":
    main()
