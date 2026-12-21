# Cyber Warning – go-live guide

A static website that needs no server. An **incident agent** (Claude, on a schedule)
researches cyber incidents worldwide and writes them into `content/incidents.json`.
GitHub checks the file, rebuilds the site and publishes it within minutes.

```
AGENT.md                     the agent's rulebook (sources, labels, what never to publish)
content/incidents.json       all incidents – written by the agent
content/corrections.md       correction requests the agent handles first
scripts/validate.py          blocks publishing if the agent writes anything malformed
scripts/update.py            builds every page in 5 languages (EN/DE/FR/IT/ES), country/sector/company
                             pages where there's enough content, sitemap.xml, robots.txt, 404
scripts/i18n.py              all interface text per language
content/scams.json           scam alerts – written by the agent
site/assets/site-config.js   brand, AdSense IDs, newsletter, affiliates
.github/workflows/update.yml validate → build → deploy (on every agent commit + every 30 min)
```

## 1. Put it online
1. Create a free GitHub account and a new **public** repository; upload all files.
2. Repository → Settings → Pages → Source: **GitHub Actions**.
3. Actions → "Update data and deploy" → Run workflow. The site is live at `https://<user>.github.io/<repo>/`.
4. Custom domain: buy one, then Settings → Pages → Custom domain, add the DNS records shown, tick "Enforce HTTPS".

## 2. Turn on the incident agent
Connect the GitHub repository to Claude and create a scheduled task (every 4 hours)
with this instruction:

> Open the repository, read AGENT.md and follow it exactly: update existing incidents,
> find new ones from the last 72 hours worldwide, validate, commit and push.

Every push triggers a rebuild. If validation fails, the live site keeps its last good version.

## 3. Automatic translation (DE/FR/IT/ES)
Create a free DeepL API account (500,000 characters a month free) or a Google Cloud
Translation key, and add it as repository secret `DEEPL_API_KEY` or `GOOGLE_TRANSLATE_API_KEY`.
Each text is translated once and remembered in `content/translations/`. Each run is capped
(`translate_max_chars_per_run` in `scripts/config.json`) so the backlog is spread out.
Until a text is translated, the incident appears in English and links to the English page.

## 4. Visitor statistics and Google
- Search Console (free): add the site, put the verification code in `scripts/config.json`
  (`google_site_verification`), then submit `https://YOUR-DOMAIN/sitemap.xml`.
- Visitor statistics: create a free Cloudflare Web Analytics site and paste the token into
  `site-config.js` (`cloudflareAnalyticsToken`). No cookies, so no consent banner needed for it.
- Brand name: change it in `site-config.js`, `scripts/config.json`, and the share image `site/assets/og.png`.

## 5. Alerts and the weekly email (Buttondown)
1. Create a Buttondown account, turn on tags, and copy your embed form URL
   (`https://buttondown.com/api/emails/embed-subscribe/YOUR-USERNAME`) into `newsletterAction` in `site-config.js`.
2. Add your Buttondown API key as repository secret `BUTTONDOWN_API_KEY`.
3. New incidents create alert emails for subscribers tagged with that company (and `major` for 1M+ people),
   in their language; every Monday a weekly briefing goes to subscribers tagged `weekly`.
4. Safety: `email_mode` in `scripts/config.json` is `draft`, so emails wait in Buttondown for you to check.
   Switch to `send` once you've reviewed a few. Double opt-in is handled by Buttondown.

## 6. Affiliate offers
Add entries to `affiliates` in `site-config.js` with `for: ["password"]` or `for: ["identity"]`.
They appear only on incidents and guides where they fit (password leaks → password manager, ID/bank leaks → identity protection),
labelled as advertising.

## 7. AI check (optional)
The free rule-based scam checker works without this. The AI check (free, 3 a day per visitor) needs a small
server function, because the AI key must stay secret. Step-by-step guide: **`worker/README.md`**
(Cloudflare Worker + Anthropic API + Resend, about 20 minutes). Until you set `aiCheck.endpoint` in
`site-config.js`, the AI box stays hidden. Paid checks are built in but switched off (see the guide).

## 8. Before applying for ads
- Fill in `impressum.html` and `privacy.html` (placeholders in [brackets]).
- Let the agent run for 2–3 weeks so the site has a few hundred incidents.
- Set your domain in `scripts/config.json` and in the canonical tags of `index.html`.
- Apply at adsense.google.com, put your `ca-pub-…` in `site-config.js` (Auto ads are on by default),
  replace `ads.txt` with the line AdSense gives you.
- AdSense → Privacy & messaging → turn on the European regulations message (needed for EU, UK and Swiss visitors).

## What the agent does each run – and what you get
The rules are in `AGENT.md` (section 1). Besides new incidents it: fills older months (backfill), adds second
sources, follows up older cases (fines, final numbers – shown as a timeline on the incident page), repairs dead
links (a weekly link check writes `content/link_report.json`), reads official scam warnings, sweeps Swiss sources
every run, adds "Am I affected?" buttons for breaches listed on Have I Been Pwned, writes the summaries at the
top of month/country pages (`content/summaries.json`) and the weekly introduction (`content/weekly_intro.json`).

Things it leaves for you – nothing is posted or changed without you:
- `content/social/YYYY-MM-DD.md` – ready-to-copy posts for X, LinkedIn and Facebook.
- `content/checker_suggestions.md` – scam checker rule ideas; tick the ones you apply.
- `content/run_log.json` – what each run did and any problems.

**Monday run report by e-mail:** subscribe your own address in Buttondown and give it the tag `owner`. Every
Monday you get the last week's numbers (new, updated, backfilled, links fixed, scam alerts), problems the agent
couldn't solve, the waiting social drafts and checker suggestions – and a warning if the agent didn't run at all.

## Scam checker quality
`tests/scamcheck/` holds known scam messages (`scam.txt`) and genuine ones (`genuine.txt`).
Every build runs `node tests/scamcheck/run.js`; if detection drops below 90 % or genuine messages
get flagged, the site isn't updated. When you see a scam the checker misses, add it to `scam.txt`
(and a genuine look-alike to `genuine.txt`), then adjust the rules in `site/assets/scamcore.js`.
Official company web addresses used for the link check are in `content/brands.json`.

## Data rules
| Source | Status |
|---|---|
| Incidents | Own summaries written by the agent, linking public sources; headline + link only, never copied text |
