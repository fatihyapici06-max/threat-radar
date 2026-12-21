# Scam checker – rule suggestions from the agent

The agent adds a line here when a new scam example isn't detected. You decide whether to change the rules in `site/assets/scamcore.js`. Tick the box when done.

- [ ] 2026-12-21 "Your pension has been recalculated to EUR 2,847.36 per month. Open your new pension notice now at rentenbescheid-drv-service.com" (only low risk) – suggested pattern: pension/benefit "recalculated" or "new notice" + link to an unknown domain containing a brand or authority word (drv, rente, pension).
- [ ] 2026-12-21 "Hi Mum, my phone got wet ... save this as my new number ... can you help me pay a bill" (not flagged) – suggested pattern: "Hi Mum/Dad" + "new number" + request to pay/transfer money (family impersonation, no link).
- [ ] 2026-12-21 "Wirtschaftskammer: Für die Verknüpfung Ihrer Firmendaten ist eine Gebühr fällig … drücken Sie die 1." – suggested pattern: robot-call script "drücken Sie (die) 1" / "press 1" + "nicht autorisiert" / "not authorised" (phone-scam signal)
- [ ] 2026-12-21 "Kontakt- und Kontodaten: Bestätigung erforderlich … sonst werden Kontofunktionen eingeschränkt: vr-verifizierung-konto.com" – suggested pattern: "Daten bestätigen" / "Bestätigung erforderlich" + link + bank threat ("Kontofunktionen eingeschränkt"); "vr-" lookalike domains for Volksbanken Raiffeisenbanken
- [ ] 2026-12-21 "This is the FTC Chairman … withdraw your cash and mail it" – suggested pattern: "withdraw (your) cash" / "mail (the) cash" / "clear your name" (government-impersonation cash scam)
- [ ] 2026-12-21 "LETTERA UFFICIALE – RISPOSTA RICHIESTA. Polizia Postale ed Europol … mandato di arresto" – suggested pattern: Italian police-summons keywords ("mandato di arresto", "lei è indagato", "Polizia Postale", "Europol", "entro 72 ore")
