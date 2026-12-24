# AI check – setup (about 20 minutes)

**Default: free.** Each visitor gets 3 AI checks a day (Claude Haiku 5.5, about USD 0.001 per check).
All visitors together are capped at 1,000 checks a day (`FREE_DAILY_CAP`), so the AI bill can't exceed about
USD 1 a day. The e-mail address is optional; if given, a copy of the report is e-mailed. Nothing is stored except
a per-visitor counter for the daily limit. For free mode you need only Cloudflare, an Anthropic API key and
(for e-mail copies) Resend – skip everything about Stripe below.

Note: the Cloudflare free plan allows about 1,000 storage writes a day, and each free check uses two. Above
roughly 500 checks a day, switch to the Workers paid plan (USD 5 a month) – check Cloudflare's current limits.

**Optional: paid checks.** Set `MODE = "both"` in `wrangler.toml` and `mode: "paid"` in `site-config.js`.
Visitors then pay per check (or buy a 5-check pack) with only their e-mail address – no account. Before you do,
read "Before charging money" below (EU VAT applies from the first sale to EU consumers).

**Costs:** Cloudflare Workers + KV free tier is enough to start. Stripe takes its fee per payment
(check the current Swiss pricing on stripe.com; on a CHF 2.50 payment the fixed part of the fee is significant,
which is why the 5-pack exists). The AI costs roughly 1–3 cents per check with the default model.
Resend has a free tier (a few thousand e-mails per month).

## You need
1. **Cloudflare account** (free) – runs the server function.
2. **Stripe account** – payments. Turn on TWINT under Settings → Payment methods (Swiss customers love it).
3. **Anthropic API key** – console.anthropic.com → API keys. Set a monthly spend limit there.
4. **Resend account** – resend.com; verify your domain so e-mails come from `check@your-domain.com`.

## Steps
1. On your computer: install Node.js, then in this `worker` folder run `npx wrangler login`.
2. Create storage: `npx wrangler kv namespace create STORE` and paste the id into `wrangler.toml`.
3. Edit `wrangler.toml`: your domain in `ALLOWED_ORIGINS` and `MAIL_FROM`, prices (in cents).
4. Add the secrets (each command asks you to paste the value):
   ```
   npx wrangler secret put ANTHROPIC_API_KEY
   npx wrangler secret put STRIPE_SECRET_KEY
   npx wrangler secret put RESEND_API_KEY
   ```
5. Deploy: `npx wrangler deploy`. Note the address it prints (e.g. `https://cyber-warning-ai.<you>.workers.dev`),
   or connect a subdomain like `ai.your-domain.com` in Cloudflare.
6. Stripe → Developers → Webhooks → add endpoint `https://<worker address>/stripe-webhook`,
   events `checkout.session.completed` and `checkout.session.async_payment_succeeded`.
   Copy the signing secret and run `npx wrangler secret put STRIPE_WEBHOOK_SECRET`.
7. In `site/assets/site-config.js` set `aiCheck.endpoint` to the worker address and make the displayed prices
   match `wrangler.toml`.
8. Test with Stripe **test mode** keys first (card 4242 4242 4242 4242), then switch to live keys.

## Before charging money
- Fill in `site/terms.html` and the new sections in `site/privacy.html` (placeholders in brackets).
- VAT: Swiss VAT only applies above CHF 100,000 yearly turnover. Selling digital services to consumers
  in the EU can require EU VAT registration (OSS) from the first sale for businesses outside the EU – ask a
  tax adviser; Stripe Tax can calculate and collect it.
- I'm not a lawyer or tax adviser; have the terms and tax setup checked.

## How it protects visitors and you
- Message, screenshot and sender are deleted as soon as the analysis is done; unpaid orders after 1 day.
- Payment is confirmed with Stripe directly (signed webhook, or a server-side check when the visitor returns).
- If the AI fails three times, a single check is refunded automatically; pack buyers get a code for all checks.
- Rate limits per visitor address; only your own domain may call the worker.
- The AI is told the message is untrusted and must not follow instructions in it.

## Admin page (ai.cyber-warning.ch/admin)

Protected by Cloudflare Access (`ACCESS_TEAM`, `ACCESS_AUD`, `ADMIN_EMAILS` in `wrangler.toml`); the Worker checks the Access token itself as well.

Tabs: Besucher (Cloudflare Web Analytics), Verhalten (own cookieless measurement), Google-Suche, Bing, Fälle (Google + own numbers per incident page), Qualität (single-source, stale claims, missing map place, overdue follow-ups, short summaries), Scam-Checker (visitor feedback per level and rule, agent rule suggestions), Agent (run log, open problems, link report, corrections), Inhalte & KI (case counts, AI checks, cost estimate, weekly e-mail).

Optional secrets (Cloudflare dashboard → Workers → cyber-warning-ai → Settings → Variables and Secrets):
- `GITHUB_TOKEN` – fine-grained GitHub token for **this repository only**, permission *Contents: Read and write* (read-only also works, then sending corrections and ticking suggestions is disabled). Needed for the tabs Agent and Scam-Checker suggestions; the repository is private.
- `BING_API_KEY` – Bing Webmaster Tools → Settings → API access.
- `RESEND_API_KEY` (+ a sender domain verified at Resend for `MAIL_FROM`) – weekly report every Monday 06:17 UTC to `REPORT_TO` or `ADMIN_EMAILS` (cron in `wrangler.toml`).

Writes from the admin page only go to `content/corrections.md` (correction requests for the agent) and `content/checker_suggestions.md` (tick a suggestion as done). They need same-origin POST with the `X-Admin` header plus a valid Access token.

## Test
`node test/test.mjs` runs the whole flow against fake Stripe/Anthropic/Resend servers.
