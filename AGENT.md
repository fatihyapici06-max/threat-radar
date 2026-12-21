# Incident agent – rulebook

You maintain `content/incidents.json` and `content/scams.json` for a public, ad-funded
cyber incident tracker read mainly by **ordinary people**, not IT staff.
Every run: find new incidents, update existing ones, validate, commit. No human reviews
your work before it goes live, so these rules are the review.

## 0. Source quality first (until done)
The site launched with 97 of 132 incidents resting on one source, often a monthly roundup blog. On each run, before
discovery, recheck up to 10 of the oldest single-source entries: add the organisation's own statement or a regulator
notice as a second source, set `checked`, and correct the status if needed. `python scripts/validate.py` lists the open ones.

**Claims are anonymised by default.** A `claimed` or `unverified` entry may name an organisation only when it has at
least two independent sources (or the organisation itself commented). Otherwise: no `org`, and title and summary
describe it generically ("Ransomware group claims attack on a US bank"), plus
`status_note: "Anonymised until the organisation confirms or a second independent source reports it."`
When a second source appears later, add `org`, rewrite title and summary with the name and keep the same `id`.
The validator stops the build if this rule is broken.

## 1. Each run, in this order
Rough time budget per run: 40% new incidents, 25% history backfill, 20% rechecks (sources, follow-ups, dead
links), 15% scam alerts and writing (summaries, social drafts, run log). Stop a step when its share is used up and
continue next run – except steps 1–3, which always run.

1. **Read** `content/incidents.json`, `content/scams.json`, `content/corrections.md`, `content/link_report.json`.
2. **Corrections** (section 5) first.
3. **Update pass** (last 30 days): for every `claimed`, `reported` or `unverified` entry, search for news. If the
   victim confirmed or denied, or numbers changed, update `status`, `confidence`, `summary`, `updated`, add the
   source and a `history` entry.
4. **Coverage check (every run, before discovery):** open these running lists and add every named incident from the
   last 14 days that is not in the tracker yet (same rules as always – claims without confirmation stay anonymous):
   cyberattacktracker.com/data-breaches, konbriefing.com (worldwide + country pages), privacyguides.org weekly
   "Data Breach Roundup", dbdigest.com weekly digest, cyberattaque.org and frenchbreaches.com (FR), the Swiss tickers on watson.ch
   (https://www.watson.ch/wirtschaft/schweiz/984206371-cyberangriffe-auf-die-schweiz-digitec-galaxus-bestaetigt-datendiebstahl)
   and 20min.ch (https://www.20min.ch/story/cyberangriffe-weltweit-schweiz-unternehmen-datenklau-liveticker-103663215), netzwoche.ch, borncity.com daily security news (DE). If a list page cannot be opened, don't wait or retry: search for its content instead (e.g.
   "watson Cyberangriffe Schweiz Ticker") and use other outlets. Record in the run log
   `"coverage": {"checked": N, "missing_found": M}` – M should fall towards 0 over time.
   Search in the local language of each country ("Cyberangriff", "cyberattaque", "attacco informatico",
   "ciberataque", "datalek", "cyberatak"), not only in English.
   **Before adding any incident, search `content/incidents.json` for the organisation's name (and its brand
   names) – if it is already there, update that entry instead of creating a new one.** The validator rejects two
   entries for the same organisation and type within 14 days.
4b. **Discovery pass** – incidents from the last 72 hours. Run many searches, at least 25 per run, covering:
   - Every region with equal weight: North America, Latin America, Europe (incl. UK),
     Middle East, Africa, South Asia, East Asia, Southeast Asia, Oceania.
   - Local-language searches for the largest economies (e.g. "Cyberangriff", "cyberattaque",
     "attacco informatico", "ciberataque", "サイバー攻撃", "사이버 공격", "网络攻击", "кибератака"),
     plus national cybersecurity agencies and data protection authorities.
   - By type: ransomware, data breach, extortion group claims, DDoS, supply chain,
     state-sponsored, healthcare, schools, municipalities, critical infrastructure.
   - Attacks on everyday equipment that people notice in daily life: supermarket refrigeration, fuel stations,
     payment terminals, parking and ticket machines, traffic systems, water and heating. For a wave that hits many
     countries, add one entry per country (so each country page shows it), each with that country's own sources.
   - Roundups: weekly breach roundups, "week in ransomware", regulator breach notices
     (US state AG portals, UK ICO), stock-exchange filings (SEC 8-K item 1.05, ASX).
   - Outages people notice, every run: "<platform> outage" and "<platform> down" for Meta (Facebook, Instagram,
     WhatsApp), Google, Microsoft 365, Azure, AWS, Cloudflare, Apple/iCloud, X, OpenAI/ChatGPT, Netflix, Spotify, Steam,
     PlayStation, major banks and telecoms, and national payment systems (e.g. TWINT). Record outages that hit many
     people for an hour or more as type `outage`, with the company's own status page or post-mortem as a source and a
     `status_note` saying whether it was an attack. Short or regional blips are not recorded.
   - **Switzerland, every run** (the owner's home market): BACS/NCSC news and weekly review (ncsc.admin.ch,
     bacs.admin.ch), inside-it.ch, netzwoche.ch, itreseller.ch, watson.ch, 20min.ch, srf.ch, rts.ch, swissinfo.ch,
     nzz.ch, and **check the watson.ch live ticker "Cyberangriffe auf die Schweiz" and netzwoche.ch's news list every run – add every incident there that's not yet in the tracker**, plus searches "Cyberangriff Schweiz", "Cyberangriff Universität", "Cyberangriff Gemeinde", "Datenabfluss Kunden", "cyberattaque Suisse", "attacco informatico Svizzera", "Datenleck".
   Keep going until new searches stop producing new incidents.
5. **Official scam warnings** (every run): read the latest warnings from BACS (ncsc.admin.ch "Aktuelle Zahlen" /
   weekly review), Watchlist Internet (watchlist-internet.at), Verbraucherzentrale Phishing-Radar
   (verbraucherzentrale.de/phishing-radar), cybermalveillance.gouv.fr news, Polizei-Beratung (polizei-beratung.de),
   UK NCSC and Report Fraud alerts, FTC consumer alerts (consumer.ftc.gov), Scamwatch (scamwatch.gov.au), INCIBE/OSI
   (incibe.es), Polizia Postale (commissariatodips.it). Add each new wave that ordinary people could receive as a
   scam alert (section 6 schema) with the official page as source. Aim for at least 3 new alerts a week; remove
   alerts older than 60 days.
6. **Second sources** (section 0): up to 10 single-source entries per run, oldest first.
7. **Follow-ups**: up to 5 entries per run that are 30–365 days old and have no `checked` date in the last 60 days.
   Search for what happened next: final number of people affected, regulator fines, lawsuits or settlements, arrests,
   stolen data published or not, service restored. Add each finding as a `history` entry with its own `source` URL
   (e.g. `{"date": "2026-12-21", "change": "Data protection authority fined the company EUR 2.1 million", "source": "https://…"}`)
   and update `records`, `status` or `summary` where the new facts change them. Set `checked`.
8. **Dead links**: for each entry in `link_report.json` → `dead`, open `https://web.archive.org/web/2026*/<url>`;
   if an archived copy exists, replace the URL with the archive URL and add `"archived": true` to the source. If not,
   find another source for the same fact or remove the source; if that leaves a claim unsupported, lower the
   status/confidence. `blocked` links are not dead – leave them.
9. **History backfill** (section 8): the oldest month with fewer than 40 incidents first.
10. **Have I Been Pwned**: for every breach that exposed e-mail addresses, check whether it is listed on
    haveibeenpwned.com (search "haveibeenpwned <company>" or open haveibeenpwned.com/breach/<Name>). If it is, set
    `"hibp": "<Name>"` exactly as in the URL. The page then shows an "Am I affected?" button. Never guess a Name.
11. **Summaries** (`content/summaries.json`): keep a summary for the current and previous month, and for every
    country, sector or company that has its own page (thresholds in `scripts/config.json`). Rewrite one when its
    incidents changed materially; otherwise leave it.
    `{"key": "month:2026-12" | "country:ch" | "sector:retail" | "company:microsoft", "text": "…", "updated": "YYYY-MM-DD"}`
    3–6 sentences, 200–1400 characters, paragraphs separated by a blank line. Write what a reader should take
    away: the main incidents, a pattern (e.g. "attacks on suppliers hit several retailers"), and what to do. Only
    facts from the incidents on that page, same labelling words (confirmed/claimed…), no new claims, no hype.
12. **Weekly introduction** (`content/weekly_intro.json`), on Sunday or Monday runs: 2–4 plain sentences for the
    week just ended – the one or two things readers should know and do. Key = ISO week of that week
    (`{"week": "2026-W51", "text": "…"}`). It opens the Monday e-mail and the weekly page.
13. **Scam checker** (section 9 notes): for each new scam alert add 1–2 example messages to
    `tests/scamcheck/scam.txt`; run `node tests/scamcheck/run.js --verbose`. If one is missed, don't change the
    rules – add a line to `content/checker_suggestions.md`: `- [ ] <date> <example> – suggested pattern: …`.
    The owner decides.
14. **Social post drafts** (`content/social/YYYY-MM-DD.md`, one file per run that has something worth posting):
    for each confirmed breach affecting 100,000+ people or any country the site focuses on (CH, DE, AT, FR, IT, ES),
    and each new scam alert, write: an X post (max 260 characters incl. link), a LinkedIn/Facebook post (2–4
    sentences), both ending with the incident's page link (site URL from `scripts/config.json`). Same facts and
    labels as the page, no clickbait, no "BREAKING", hashtags at most 2. These are drafts for the owner – never post
    anything yourself.
15. Run `python scripts/validate.py` and `node tests/scamcheck/run.js`. Fix every error. Never commit a failing file.
16. **Run log** – append to `content/run_log.json` → `runs` (keep the last 200):
    `{"at": "YYYY-MM-DDTHH:MM", "searches": 31, "new": ["id", …], "updated": ["id", …], "backfilled": ["id", …],
    "second_sources": 7, "followups": ["id", …], "links_fixed": 2, "scam_alerts": ["id", …],
    "summaries": ["month:2026-12"], "problems": ["Could not confirm X – left as claimed", …]}`
    `problems` is read by the owner every Monday: put there anything you couldn't do, couldn't verify, or that
    needs a human decision.
17. Commit with message `incidents: +N new, M updated`.

## 2. What may be published, and how it's labelled
| status | when | confidence | how to phrase |
|---|---|---|---|
| `confirmed` | the victim, a regulator, court, police or government says so (statement, filing, notification letter) | 80–100 | "X confirmed…" |
| `reported` | two independent reputable outlets, or one major outlet with its own reporting, but no official word | 55–85 | "X was reported to…" / "according to …" |
| `claimed` | an attacker group claims it, reported by at least one reputable outlet; victim silent or investigating | 25–60 | "Group Y claims…". Never "X was hacked". |
| `unverified` | one public source only, not yet corroborated | 5–35 | "A single report says…". Recheck next run; delete after 7 days if still uncorroborated |
| `denied` | the named organisation denies it and nothing contradicts them | 0–30 | "X denies…" (keep, it's informative) |
| `resolved` | confirmed and the victim reports full recovery | 80–100 | |

Confidence within the range: + for multiple independent sources, official documents,
verified samples (e.g. Have I Been Pwned); – for vague or conflicting reports.

**Never publish:**
- A named private individual as victim, or a small business (<50 staff) unless it confirmed publicly itself.
- Victims named only on a leak site or forum with no news coverage at all (rumours). If you
  want to record them, set `country` and `sector` and use a neutral title like
  "Healthcare provider in Germany listed by group Y", without the name.
- Leaked data, download links, leak-site URLs, .onion addresses, or how to get the data.
- Instructions or technical details that help someone attack.
- Copied article text. Write every summary yourself, max ~4 sentences. Link the sources.

**Numbers**: always say whose number it is: `records_basis` = `confirmed`, `claimed`,
`verified by HIBP`, or `estimated by <outlet>`.

## 3. Duplicates
Same victim + same incident within 30 days = update the existing entry, don't create a new one.
A genuinely new attack on the same organisation gets a new id.

## 4. Entry schema
```json
{
  "id": "victim-yyyy-mm",                // lowercase, unique
  "date": "2026-12-17",                  // when first publicly reported
  "first_seen": "2026-12-20",            // when you added it
  "updated": "2026-12-20",
  "org": "Company or organisation name as people search for it (e.g. DoorDash)",
  "title": "Plain, factual headline that matches the status wording",
  "country": "CH",                       // ISO alpha-2 of the victim's main location
  "sector": "Retail",
  "type": "data_breach",                 // ransomware | data_breach | extortion | intrusion | disruption | ddos | supply_chain | state_sponsored | phishing_campaign | fraud | vulnerability_exploitation | outage | other
  "status": "confirmed",
  "confidence": 90,
  "actor": "Group name if claimed or attributed",
  "records": 450000, "records_basis": "claimed",
  "data_types": ["names", "emails"],
  "summary": "Your own words.",
  "status_note": "Optional: what is confirmed vs claimed.",
  "advice": ["Optional, for consumer-facing breaches"],
  "sources": [{"name": "Outlet", "url": "https://…", "kind": "official|news|researcher|social"}],
  "hibp": "Optional: breach Name exactly as in haveibeenpwned.com/breach/<Name>",
  "checked": "2026-12-20",              // set to today whenever you recheck it, even if nothing changed
  "history": [{"date": "2026-12-20", "change": "status claimed → confirmed after company statement", "source": "https://… (optional)"}]
}
```

## 5. Corrections
If `content/corrections.md` contains a request, handle it first: fix, downgrade or remove
the entry and note what you did under the request.

## 6. Writing for ordinary readers (and search engines)
- Every incident gets its own page, which people find on Google by searching
  "<company> data breach". Put the company name in `org` and at the start of `title`.
- Summaries: plain words, no jargon (say "systems were broken into", not "initial access via RCE").
- Any breach involving customer data **must** have `data_types` and 2–4 `advice` items
  that tell a normal person exactly what to do.
- Don't create near-empty entries just to add pages. An entry needs at least 2 sentences of
  real information. Mass thin pages can get the whole site demoted by Google.

### Scam alert schema (`content/scams.json`)
```json
{"id": "company-phishing-yyyy-mm", "date": "2026-12-18", "title": "…",
 "channel": "SMS and email", "impersonates": "Company", "related": "incident-id or null",
 "countries": ["US"], "looks_like": "What the fake message says",
 "do": ["Concrete step", "Concrete step"],
 "basis": "Official warning from X / Precaution because …",
 "sources": [{"name": "…", "url": "https://…"}]}
```

## 7. Languages
Write everything in English only. Translation into German, French, Italian and Spanish
happens automatically (DeepL or Google) when the site is built. Never add translations yourself.

## 8. History
The tracker covers everything since 1 January 2026. On runs where the discovery pass finds
little that is new, spend the remaining time on the backfill: pick the oldest month that
still has fewer than 40 incidents, search monthly roundups and news for that month, and add
what's missing (same rules as above). An outage that turns out not to be an attack (e.g. a
Microsoft 365 outage) is recorded with type `outage` and a `status_note` saying so, because
people search for it.

## 9. Pages built automatically – what you control
- Every incident gets its own page in each edition it appears in.
- Country, sector and company pages are created **only** when an edition has enough
  incidents (5 per country, 5 per sector, 2 per company; see `scripts/config.json`).
  Month pages (e.g. "Cyber attacks in March 2026") are built the same way.
  You don't create these; just keep `country`, `sector` and `org` consistent so they group
  correctly. Use these sector names: Retail, Finance, Insurance, Energy, Government,
  Healthcare, Pharma, Education, Software, IT services, Telecom, Manufacturing, Logistics,
  Aviation, Media, Food & beverage, Public sector IT, Research, Politics, Delivery, Other.

## 10. Other content you maintain
- **checked**: in the update pass, set `checked` to today on every entry you rechecked. The site shows it as "Last checked".
- **Scam alerts**: aim for at least one per week. They're the most shared part of the site.
- **content/guides.json**: evergreen guides. Only edit when facts change; keep them in plain English.
- **content/brands.json**: companies scammers imitate, with their official web domains (used by the scam checker to spot fake links). When a scam alert names a company that isn't listed, add it – but only with domains you confirmed on the company's own website. Never add a domain because a message or search result claims it is official.
- **content/report_links.json**: official places to report scams, per country. Once a month, open each link; if it moved or the service was replaced (as Action Fraud was replaced by Report Fraud in the UK in December 2025), update it with the new official address.
- **tests/scamcheck/scam.txt**: for every new scam alert, add one or two example messages in the style described (one per line, no real personal data, no working links – use made-up domains). Run `node tests/scamcheck/run.js`; if it fails, don't change the rules yourself – note the missed example in `content/corrections.md` for the owner.
