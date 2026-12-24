// ===== The only file you need to edit to go live =====
window.SITE = {
  brand: "Cyber Warning",                 // your site name (also set it in scripts/config.json)

  // Google AdSense: paste your publisher ID (ca-pub-...).
  adsenseClient: "",

  // true  = Auto ads: Google places ads automatically (recommended to start).
  // false = only the fixed ad spaces below are used.
  autoAds: true,
  adSlots: { top: "", mid: "", side: "", bottom: "" },

  // Visitor statistics: free Cloudflare Web Analytics token (no cookies, no consent banner).
  cloudflareAnalyticsToken: "",

  // Newsletter + alerts: your Buttondown embed form URL,
  // e.g. "https://buttondown.com/api/emails/embed-subscribe/YOUR-USERNAME".
  // Alert choices are sent as tags (company-<name>, major, weekly).
  newsletterAction: "",

  // Your own ad (house ad), e.g. for bot-service.ch. Shown with the label "Werbung" / "Advertisement".
  // enabled: true to show it. pages: which page types (incident, sector, company, country, month).
  // slots: which ad spaces it takes (top, mid, side, bottom); the other spaces stay for Google ads.
  houseAd: {
    enabled: false,
    url: "https://bot-service.ch",
    pages: ["incident", "sector", "company", "country"],
    slots: ["mid"],
    text: {
      de: { title: "Ihre Website mit KI gebaut? Lassen Sie den Code prüfen.", body: "bot-service.ch aus Zürich prüft KI-generierten Code Zeile für Zeile auf Sicherheitslücken und Fehler – bevor Angreifer sie finden.", cta: "Mehr erfahren →" },
      en: { title: "Built your app with AI? Get the code reviewed.", body: "bot-service.ch in Zurich reviews AI-generated code line by line for security holes and bugs – before attackers find them.", cta: "Learn more →" },
      fr: { title: "Votre site créé avec l'IA ? Faites vérifier le code.", body: "bot-service.ch à Zurich vérifie ligne par ligne le code généré par l'IA, à la recherche de failles de sécurité et d'erreurs.", cta: "En savoir plus →" },
      it: { title: "Sito creato con l'IA? Fate controllare il codice.", body: "bot-service.ch a Zurigo controlla riga per riga il codice generato dall'IA alla ricerca di falle di sicurezza ed errori.", cta: "Scopri di più →" },
    },
  },

  // Affiliate products. Only add real affiliate links.
  // Each: { name, why, url, cta, for: ["password"] or ["identity"] }
  // "password" offers appear on incidents where passwords/emails leaked, "identity" where ID, bank or birth data leaked.
  affiliates: [],

  // Paid AI check on the scam checker page (see worker/README.md).
  // endpoint: the address of your Cloudflare Worker, e.g. "https://ai.your-domain.com".
  // Leave empty to hide the AI check. mode "free": free check with a daily limit (no payment).
  // mode "paid": paid checks and packs – also set MODE = "both" in worker/wrangler.toml. Prices shown here only.
  // turnstileSiteKey: public site key of the Cloudflare Turnstile widget (bot check for the free AI check).
  // If the endpoint can't be reached, the site quietly stays fully local (no AI box, no online link check).
  aiCheck: { endpoint: "https://ai.cyber-warning.ch", mode: "free", turnstileSiteKey: "0x4AAAAAAHAGp8d8vbJ-lt9Z", priceSingle: "CHF 2.50", pricePack: "CHF 9.00", packSize: 5 },
  affiliateLabel: "Advertisement"
};
