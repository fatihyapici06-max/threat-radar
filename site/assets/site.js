// Page data lives in non-executable JSON blocks (<script type="application/json" id="d-NAME">), so the
// Content Security Policy can forbid inline scripts. cwData("NAME") reads one (cached).
window.cwData = (() => { const c = {}; return (n) => { if (c[n] !== undefined) return c[n]; const el = document.getElementById("d-" + n); if (!el) return undefined; try { return (c[n] = JSON.parse(el.textContent)); } catch { return undefined; } }; })();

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
      const I = (window.I18N || (window.cwData && cwData("I18N")) || {}).langs?.[want]?.hint || link.textContent;
      const h = $("#lang-hint");
      h.innerHTML = `<a href="${esc(link.getAttribute("href"))}">${esc(I)} →</a> <button aria-label="Close">×</button>`;
      h.hidden = false;
      h.querySelector("button").onclick = () => { h.hidden = true; try { localStorage.setItem("langHintDismissed", "1"); } catch {} };
    }
  } catch {}

  // ---- home page map: load the self-hosted map library only when the map scrolls into view ----
  (() => {
    const sec = document.querySelector(".home-map[data-js]");
    if (!sec) return;
    let done = false;
    const load = () => {
      if (done) return; done = true;
      JSON.parse(sec.dataset.css || "[]").forEach((u) => { const l = document.createElement("link"); l.rel = "stylesheet"; l.href = u; document.head.appendChild(l); });
      const js = JSON.parse(sec.dataset.js || "[]");
      (function next(i) { if (i >= js.length) return; const t = document.createElement("script"); t.src = js[i]; t.onload = () => next(i + 1); document.body.appendChild(t); })(0);
    };
    if ("IntersectionObserver" in window) new IntersectionObserver((en, o) => { if (en.some((x) => x.isIntersecting)) { o.disconnect(); load(); } }, { rootMargin: "300px" }).observe(sec);
    else load();
  })();

  // ---- warnings page: search and filters ----
  (() => {
    const q = document.getElementById("w-q"); if (!q) return;
    const ch = document.getElementById("w-ch"), cc = document.getElementById("w-cc"), r = document.getElementById("w-reset"), n = document.getElementById("w-none"), cnt = document.getElementById("w-count");
    const run = () => {
      const cards = [...document.querySelectorAll("#warn-list .scam")], tot = cards.length;
      const t = (q.value || "").toLowerCase().trim(), c = ch.value, k = cc ? cc.value : ""; let v = 0;
      cards.forEach((a) => {
        const ok = (!t || a.textContent.toLowerCase().includes(t)) && (!c || (" " + a.dataset.ch + " ").includes(" " + c + " ")) && (!k || !a.dataset.cc || (" " + a.dataset.cc + " ").includes(" " + k + " "));
        a.hidden = !ok; if (ok) v++;
      });
      const act = !!(t || c || k); r.hidden = !act; n.hidden = v > 0; cnt.textContent = act ? v + " / " + tot : "";
    };
    q.addEventListener("input", run); ch.addEventListener("change", run); if (cc) cc.addEventListener("change", run);
    r.addEventListener("click", () => { q.value = ""; ch.value = ""; if (cc) cc.value = ""; run(); });
  })();

  // ---- "check a message" boxes on incident pages: hand the text to the checker without putting it in the address ----
  document.querySelectorAll("form.ck-handoff").forEach((f) => f.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const t = (f.querySelector("textarea") || {}).value || "";
    if (!t.trim()) return;
    try { sessionStorage.setItem("ckText", t.trim()); } catch (e) { /* ignore */ }
    if (window.cwTrack) cwTrack("check", "from-incident");
    location.href = f.getAttribute("action");
  }));

  // ---- own anonymous usage statistics: no cookies, no storage, no identifiers ----
  // Sends per page view: path, active reading time, scroll depth, previous page on this site, a few tool events.
  (() => {
    const api = ((S.aiCheck || {}).endpoint || "").replace(/\/$/, "");
    // owner opt-out for this browser: open any page with ?notrack=1 (undo with ?notrack=0)
    let mine = false;
    try {
      const nt = new URLSearchParams(location.search).get("notrack");
      if (nt === "1") localStorage.setItem("cw_notrack", "1");
      if (nt === "0") localStorage.removeItem("cw_notrack");
      mine = localStorage.getItem("cw_notrack") === "1";
      if (nt === "1" || nt === "0") { const b = document.createElement("div"); b.textContent = mine ? "Statistik: Ihre Besuche in diesem Browser werden nicht mehr gezählt." : "Statistik: Ihre Besuche werden wieder gezählt."; b.style.cssText = "position:fixed;bottom:12px;left:12px;right:12px;z-index:99;background:#111827;color:#fff;padding:10px 14px;border-radius:10px;font:14px system-ui;text-align:center"; document.body.appendChild(b); setTimeout(() => b.remove(), 6000); }
    } catch { /* storage blocked */ }
    if (!api || mine || navigator.doNotTrack === "1" || !navigator.sendBeacon || /^(localhost|127\.)/.test(location.hostname)) { window.cwTrack = () => {}; return; }
    const path = location.pathname.replace(/\.html$/, "").replace(/\/index$/, "/") || "/";
    let ref = "";
    try { const r = new URL(document.referrer); ref = r.host === location.host ? (r.pathname.replace(/\.html$/, "").replace(/\/index$/, "/") || "/") : r.hostname.replace(/^www\./, ""); } catch { /* direct */ }
    let active = 0, since = document.visibilityState === "visible" ? Date.now() : 0, scroll = 0, sent = false, events = [];
    const measure = () => { const h = document.documentElement.scrollHeight - innerHeight; scroll = Math.max(scroll, h <= 0 ? 100 : Math.min(100, Math.round((scrollY / h) * 100))); };
    addEventListener("scroll", measure, { passive: true }); measure();
    window.cwTrack = (name, value) => { if (events.length < 10) events.push([String(name).slice(0, 20), String(value ?? "").slice(0, 60)]); };
    const flush = () => {
      if (since) { active += Date.now() - since; since = 0; }
      const t = Math.min(1800, Math.round(active / 1000)); active = 0;
      if (sent && !t && !events.length) return;
      const body = JSON.stringify({ p: path, r: sent ? "" : ref, t, s: sent ? 0 : scroll, f: sent ? 0 : 1, w: innerWidth < 760 ? "mobile" : "desktop", l: lang, e: events });
      events = []; sent = true;
      navigator.sendBeacon(api + "/m", new Blob([body], { type: "text/plain" }));
    };
    document.addEventListener("visibilitychange", () => { if (document.visibilityState === "hidden") flush(); else since = Date.now(); });
    addEventListener("pagehide", flush);
    document.addEventListener("click", (e) => {
      const a = e.target.closest && e.target.closest("a[href]");
      if (!a) return;
      try { const u = new URL(a.href, location.href); if (u.host && u.host !== location.host && /^https?:$/.test(u.protocol)) cwTrack("out", u.hostname.replace(/^www\./, "")); } catch { /* ignore */ }
    }, true);
  })();

  // ---- newsletter + affiliates ----
  const form = $("#nl-form");
  if (form) {
    form.addEventListener("submit", () => window.cwTrack && cwTrack("newsletter", "submit"));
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
