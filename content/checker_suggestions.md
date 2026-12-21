# Scam checker – rule suggestions from the agent

The agent adds a line here when a new scam example isn't detected. You decide whether to change the rules in `site/assets/scamcore.js`. Tick the box when done.

- [ ] 2026-12-21 "Your pension has been recalculated to EUR 2,847.36 per month. Open your new pension notice now at rentenbescheid-drv-service.com" (only low risk) – suggested pattern: pension/benefit "recalculated" or "new notice" + link to an unknown domain containing a brand or authority word (drv, rente, pension).
- [ ] 2026-12-21 "Hi Mum, my phone got wet ... save this as my new number ... can you help me pay a bill" (not flagged) – suggested pattern: "Hi Mum/Dad" + "new number" + request to pay/transfer money (family impersonation, no link).
