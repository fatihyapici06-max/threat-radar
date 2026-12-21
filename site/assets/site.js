// Shared by every page: brand name, ads, analytics, language hint, newsletter, affiliates.
(() => {
  const S = window.SITE || {};
  const $ = (s) => document.querySelector(s);
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const lang = document.body.dataset.lang || "de";
  if (S.brand) document.querySelectorAll("[data-brand]").forEach((e) => (e.textContent = S.brand));

  // ---- menu button (tablets and phones) ----
  const top = $(".top"), mb = $(".menu-btn");
  if (top && mb) {
    const set = (open) => { top.classList.toggle("open", open); mb.setAttribute("aria-expanded", String(open)); };
    mb.addEventListener("click", () => set(!top.classList.contains("open")));
    document.addEventListener("keydown", (e) => { if (e.key === "Escape" && top.classList.contains("open")) { set(false); mb.focus(); } });
    document.addEventListener("click", (e) => { if (top.classList.contains("open") && !top.contains(e.target)) set(false); });
    top.querySelectorAll("nav a").forEach((a) => a.addEventListener("click", () => set(false)));
  }

  // ---- own ad (house ad, e.g. bot-service.ch) – always labelled as advertising ----
  const H = S.houseAd || {};
  const onPage = (H.pages || []).some((p) => location.pathname.includes("/" + p + "/"));
  if (H.enabled && onPage) {
    const t = (H.text || {})[lang] || (H.text || {}).de || {};
    const lbl = { de: "Werbung", en: "Advertisement", fr: "Publicité", it: "Pubblicità" }[lang] || "Werbung";
    (H.slots || ["mid"]).forEach((name) => {
      const el = document.querySelector(`.ad[data-slot="${name}"]`);
      if (!el || !t.title) return;
      el.removeAttribute("data-slot"); el.classList.remove("placeholder"); el.style.display = "";
      el.innerHTML = `<div class="house-ad"><span class="ad-label">${esc(lbl)}</span><b>${esc(t.title)}</b><p>${esc(t.body || "")}</p>` +
        `<a class="cta" href="${esc(/^https:/.test(H.url || "") ? H.url : "#")}" target="_blank" rel="sponsored noopener">${esc(t.cta || "→")}</a></div>`;
    });
  }

  // ---- ads ----
  const slots = document.querySelectorAll(".ad[data-slot]");
  if (!S.adsenseClient) {
    // No ad account yet: remove the empty ad spaces (add ?showads to the address to see where they go).
    if (/[?&]showads\b/.test(location.search)) slots.forEach((el) => { el.classList.add("placeholder"); el.textContent = "Ad"; });
    else slots.forEach((el) => { el.style.display = "none"; });
  } else {
    const s = document.createElement("script");
    s.async = true; s.crossOrigin = "anonymous";
    s.src = "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=" + encodeURIComponent(S.adsenseClient);
    document.head.appendChild(s);
    if (S.autoAds) slots.forEach((el) => el.remove()); // Google places ads itself
    else slots.forEach((el) => {
      const id = (S.adSlots || {})[el.dataset.slot];
      if (!id) return el.remove();
      const ins = document.createElement("ins");
      ins.className = "adsbygoogle"; ins.style.display = "block";
      Object.assign(ins.dataset, { adClient: S.adsenseClient, adSlot: id, adFormat: "auto", fullWidthResponsive: "true" });
      el.innerHTML = '<span class="ad-label">Ad</span>'; el.appendChild(ins);
      (window.adsbygoogle = window.adsbygoogle || []).push({});
    });
  }

  // ---- visitor statistics (Cloudflare Web Analytics: free, no cookies, no consent banner needed) ----
  if (S.cloudflareAnalyticsToken) {
    const a = document.createElement("script");
    a.defer = true; a.src = "https://static.cloudflareinsights.com/beacon.min.js";
    a.dataset.cfBeacon = JSON.stringify({ token: S.cloudflareAnalyticsToken });
    document.head.appendChild(a);
  }

  // ---- suggest the visitor's language edition ----
  try {
    const want = (navigator.languages || [navigator.language]).map((l) => l.slice(0, 2)).find((l) => ["de", "en", "fr", "it"].includes(l));
    const link = want && want !== lang && document.querySelector(`.langs a[hreflang="${want}"]`);
    if (link && !localStorage.getItem("langHintDismissed")) {
      const I = window.I18N?.langs?.[want]?.hint || link.textContent;
      const h = $("#lang-hint");
      h.innerHTML = `<a href="${esc(link.getAttribute("href"))}">${esc(I)} →</a> <button aria-label="Close">×</button>`;
      h.hidden = false;
      h.querySelector("button").onclick = () => { h.hidden = true; try { localStorage.setItem("langHintDismissed", "1"); } catch {} };
    }
  } catch {}

  // ---- newsletter + affiliates ----
  const form = $("#nl-form");
  if (form) {
    if (S.newsletterAction) form.action = S.newsletterAction;
    else form.onsubmit = (e) => { e.preventDefault(); $("#nl-note").textContent = $("#nl-note").dataset.soon; };
  }
  // copy-link buttons
  document.querySelectorAll(".copy").forEach((b) => (b.onclick = async () => {
    try { await navigator.clipboard.writeText(b.dataset.url); b.textContent = b.dataset.done; } catch {}
  }));
  // contextual affiliate offers: only where they fit the incident (e.g. password leak -> password manager)
  const slot = $("#aff-slot");
  if (slot && (S.affiliates || []).length) {
    const want = (slot.dataset.aff || "").split(",").filter(Boolean);
    const fit = S.affiliates.filter((a) => (a.for || []).some((k) => want.includes(k))).slice(0, 2);
    if (fit.length) slot.innerHTML = `<div class="aff-box"><span class="ad-label">${esc(S.affiliateLabel || "Advertisement")}</span>` + fit.map((a) => `<div class="aff"><b>${esc(a.name)}</b><div>${esc(a.why)}</div><a class="cta" href="${esc(/^https:/.test(a.url) ? a.url : "#")}" target="_blank" rel="sponsored noopener">${esc(a.cta || "→")}</a></div>`).join("") + "</div>";
  }
  const aff = S.affiliates || [];
  if ($("#affiliates") && aff.length) {
    $("#affiliates").innerHTML = aff.map((a) => `<div class="aff"><div class="lab">Affiliate</div><b>${esc(a.name)}</b><div>${esc(a.why)}</div><a class="cta" href="${esc(/^https:/.test(a.url) ? a.url : "#")}" target="_blank" rel="sponsored noopener">${esc(a.cta || "→")}</a></div>`).join("");
  }
})();

// close the language dropdown on outside click / Escape
document.addEventListener("click", (ev) => {
  document.querySelectorAll("details.langs[open]").forEach((d) => { if (!d.contains(ev.target)) d.removeAttribute("open"); });
});
document.addEventListener("keydown", (ev) => {
  if (ev.key === "Escape") document.querySelectorAll("details.langs[open]").forEach((d) => d.removeAttribute("open"));
});
