// ===== The only file you need to edit to go live =====
window.SITE = {
  brand: "Threat Radar",                 // your site name (also set it in scripts/config.json)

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

  // Affiliate products. Only add real affiliate links.
  // Each: { name, why, url, cta, for: ["password"] or ["identity"] }
  // "password" offers appear on incidents where passwords/emails leaked, "identity" where ID, bank or birth data leaked.
  affiliates: [],

  // Paid AI check on the scam checker page (see worker/README.md).
  // endpoint: the address of your Cloudflare Worker, e.g. "https://ai.your-domain.com".
  // Leave empty to hide the AI check. mode "free": free check with a daily limit (no payment).
  // mode "paid": paid checks and packs – also set MODE = "both" in worker/wrangler.toml. Prices shown here only.
  aiCheck: { endpoint: "", mode: "free", priceSingle: "CHF 2.50", pricePack: "CHF 9.00", packSize: 5 },
  affiliateLabel: "Advertisement"
};
