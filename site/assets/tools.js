// Scam checker, personal risk check and alert signup. Everything runs in the browser.
(() => {
  const I = window.I18N || (window.cwData && cwData("I18N")) || {};
  const S = window.SITE || {};
  const $ = (s) => document.querySelector(s);
  const lang = document.body.dataset.lang || "de";
  const P = document.body.dataset.prefix || "";
  const root = P + (lang === "de" ? "" : lang + "/");
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const slug = (s) => String(s).toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/&/g, "and").replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
  const store = { get(k, d) { try { return JSON.parse(localStorage.getItem(k)) ?? d; } catch { return d; } }, set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch {} } };
  const loadData = async () => {
    const [inc, sc] = await Promise.all(["incidents", "scams"].map((n) => fetch(`${P}data/${n}.${lang}.json`).then((r) => r.json()).catch(() => ({ items: [] }))));
    return { inc: inc.items || [], scams: sc.items || [] };
  };
  const href = (x) => `${x.tr === false ? P + "en/" : root}incident/${encodeURIComponent(x.id)}.html`;

  // ---------- company picker (shared by risk check and alerts) ----------
  // Suggestions appear only while typing and disappear when the field is empty.
  function picker(box, orgs, chosen, onChange, allowFree) {
    const input = box.querySelector("input"), sug = box.querySelector(".sug"), chips = box.querySelector(".chips");
    const draw = () => {
      chips.innerHTML = chosen.map((o) => `<button type="button" class="chip on" data-o="${esc(o)}">${esc(o)} ×</button>`).join("");
      chips.querySelectorAll("button").forEach((b) => (b.onclick = () => { chosen.splice(chosen.indexOf(b.dataset.o), 1); draw(); onChange(); }));
    };
    const add = (o) => { if (o && !chosen.includes(o)) chosen.push(o); input.value = ""; sug.innerHTML = ""; draw(); onChange(); };
    input.addEventListener("input", () => {
      const q = input.value.trim().toLowerCase();
      if (q.length < 2) { sug.innerHTML = ""; return; }
      const hits = orgs.filter((o) => o.toLowerCase().includes(q) && !chosen.includes(o)).slice(0, 8);
      const exact = hits.some((o) => o.toLowerCase() === q || o.toLowerCase().split(/[\s-]+/).some((w) => w.startsWith(q)));
      sug.innerHTML = hits.map((o) => `<button type="button" class="chip" data-o="${esc(o)}">${esc(o)}</button>`).join("")
        + (allowFree && !exact && q.length >= 3 ? `<button type="button" class="chip add" data-o="${esc(input.value.trim())}">${esc((I.al_add || "+ {x}").replace("{x}", input.value.trim()))}</button>` : "");
      sug.querySelectorAll("button").forEach((b) => (b.onclick = () => add(b.dataset.o)));
    });
    input.addEventListener("keydown", (e) => {
      if (e.key !== "Enter") return;
      e.preventDefault();
      const first = sug.querySelector("button");
      add(first ? first.dataset.o : input.value.trim());
    });
    input.addEventListener("blur", () => setTimeout(() => { if (!input.value) sug.innerHTML = ""; }, 200));
    draw();
    return add;
  }

  // ---------- scam checker ----------
  const TZC = { "Europe/Zurich": "CH", "Europe/Berlin": "DE", "Europe/Vienna": "AT", "Europe/Paris": "FR", "Europe/Rome": "IT", "Europe/Madrid": "ES", "Europe/London": "GB", "Europe/Dublin": "IE", "Europe/Amsterdam": "NL", "America/New_York": "US", "America/Chicago": "US", "America/Denver": "US", "America/Los_Angeles": "US", "America/Toronto": "CA", "America/Vancouver": "CA", "Australia/Sydney": "AU", "Australia/Melbourne": "AU", "Australia/Brisbane": "AU", "Australia/Perth": "AU", "Pacific/Auckland": "NZ" };
  const myCountry = () => {
    try { const s = localStorage.getItem("myCountry"); if (s) return s; } catch {}
    for (const l of navigator.languages || []) { const m = l.match(/-([A-Z]{2})$/); if (m) return m[1]; }
    try { return TZC[Intl.DateTimeFormat().resolvedOptions().timeZone] || ""; } catch { return ""; }
  };
  const fill = (s, o) => String(s || "").replace(/\{(\w)\}/g, (_, k) => (o[k] ?? ""));

  // Message text with numbered highlights for each finding.
  function highlight(text, items) {
    const spans = [];
    items.forEach((it, n) => (it.ranges || []).forEach(([a, b]) => spans.push([a, b, n + 1])));
    spans.sort((x, y) => x[0] - y[0] || y[1] - x[1]);
    let out = "", pos = 0;
    for (const [a, b, n] of spans) {
      if (a < pos) continue;
      out += esc(text.slice(pos, a)) + `<mark class="hl">${esc(text.slice(a, b))}<sup>${n}</sup></mark>`;
      pos = b;
    }
    return out + esc(text.slice(pos));
  }

  async function scamChecker() {
    const C = window.ScamCore;
    const [{ inc, scams }, brandsRaw, reports] = await Promise.all([
      loadData(),
      fetch(`${P}data/brands.json`).then((r) => r.json()).catch(() => ({ items: [] })),
      fetch(`${P}data/report_links.json`).then((r) => r.json()).catch(() => ({ countries: {} })),
    ]);
    const brands = C.prepBrands(brandsRaw.items || []);
    const A = S.aiCheck || {};
    const api = (A.endpoint || "").replace(/\/$/, "");
    // Is the server function reachable? Without it, everything stays local and the AI box stays hidden.
    const health = api ? fetch(api + "/health").then((r) => (r.ok ? r.json() : null)).catch(() => null) : Promise.resolve(null);
    const apiUp = health.then((h) => !!(h && h.ok));
    function showAI() { health.then((h) => { if (h && h.ai) $("#ai").hidden = false; }); }
    const country = myCountry();
    // incident companies (for the "had a recent incident" hint)
    const STOP = new Set(["group", "bank", "banks", "international", "department", "services", "systems", "energy", "digital", "national", "health", "airport", "university", "ministry", "insurance", "securities", "communications", "solutions", "holdings", "authority", "municipalities", "supermarkets", "french", "belgian", "danish", "japan", "canada", "records", "outage", "vendor", "users", "state", "county"]);
    const incBrands = [...new Set(inc.map((x) => x.org).filter(Boolean))].flatMap((o) => {
      const parts = o.split(/[,()/]| via /).map((s) => s.trim()).filter((s) => s.length > 3);
      const words = o.split(/[\s,()/&.]+/).filter((w) => w.length >= 5 && !STOP.has(w.toLowerCase()));
      return [...new Set([...parts, ...words])].map((s) => [s, o]);
    }).sort((a, b) => b[0].length - a[0].length);
    let last = null, linkRun = 0, aiRun = 0, imageData = null;

    // Clear everything that belongs to the previous message, so an old result never sits under a new one.
    function resetResults() {
      $("#ck-result").innerHTML = "";
      $("#ck-links-online").innerHTML = ""; linkRun++;
      const fb = $("#ck-fb"); fb.hidden = true; fb.innerHTML = "";
      $("#ai-result").innerHTML = ""; $("#ai-msg").textContent = ""; aiRun++;
      $("#ai-free").disabled = false;
      $("#help").classList.remove("hl-box");
    }
    $("#ck-text").addEventListener("input", () => {
      const t = $("#ck-text").value;
      if (last && t !== last.text) { resetResults(); last = null; }
      if (!t.trim()) { imageData = null; $("#ai-img-row").hidden = true; $("#ck-ocr").textContent = ""; }
    });

    $("#ck-btn").onclick = () => {
      const t = $("#ck-text").value;
      if (!t.trim()) return;
      resetResults();
      const r = C.analyze(t, { _prepped: brands, sender: $("#ck-sender").value, country });
      last = { text: t, r };
      const items = r.signals.map((x) => ({ ranges: x.ranges, label: I.sig[x.key] || x.key }));
      r.links.forEach((L) => L.issues.forEach((i) => items.push({ ranges: [L.range], label: fill(I.lk[i.k], { x: i.brand, t: i.tld }) })));
      const sIssues = r.sender.issues.map((i) => fill(I.si[i.k], { x: i.brand, c: (window.CNAMES || {})[i.cc] || i.cc }));
      const cls = { high: "bad", mid: "warn", low: "low", none: "ok" }[r.level];
      if (window.cwTrack) cwTrack("check", r.level);
      const msg = { high: I.ck_high, mid: I.ck_mid, low: I.ck_low, none: I.ck_none }[r.level];
      let html = `<div class="verdict ${cls}">${esc(msg)}</div>`;
      if (items.length || sIssues.length) {
        html += `<p class="hint">${esc(I.ck_marks)}</p><div class="ck-quote">${highlight(t, items)}</div><ol class="signals">${items.map((x) => `<li>${esc(x.label)}</li>`).join("")}</ol>`;
        if (sIssues.length) html += `<ul class="signals">${sIssues.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>`;
      }
      if (r.links.length) html += `<h3>${esc(I.ck_links_h)}</h3><ul class="ck-links">${r.links.map((L) => `<li><code>${esc(L.host)}</code> – ${L.official ? `<span class="ok-t">${esc(fill(I.ck_link_ok, { x: L.official }))}</span>` : L.issues.length ? esc(L.issues.map((i) => fill(I.lk[i.k], { x: i.brand, t: i.tld })).join(" · ")) : esc(I.ck_link_unknown)}</li>`).join("")}</ul>`;
      if (r.positives.length) html += `<p class="hint"><b>${esc(I.ck_good_h)}:</b> ${esc(r.positives.map((p) => fill(I.pos[p.k], { x: p.brand })).join(" · "))}</p>`;
      const al = C.matchAlerts(t, r, scams);
      if (al.length) html += `<div class="todo warnbox"><b>${esc(I.ck_alert_h)}</b>${al.map((s) => `<p><b>${esc(s.title)}</b> <span class="hint">${esc(s.date)}</span></p><ul>${(s.do || []).map((d) => `<li>${esc(d)}</li>`).join("")}</ul>`).join("")}</div>`;
      const low = t.toLowerCase();
      const b = incBrands.find(([s]) => low.includes(s.toLowerCase()));
      if (b) {
        const rel = inc.filter((x) => x.org === b[1]).slice(0, 2);
        if (rel.length) html += `<div class="todo"><b>${esc(I.ck_brand.replace("{x}", b[0]))}</b><ul>${rel.map((x) => `<li><a href="${href(x)}">${esc(x.title)}</a></li>`).join("")}</ul></div>`;
      }
      $("#ck-result").innerHTML = html;
      showAI();
      onlineLinks(r);
      feedbackBox(r);
      if (r.level === "high" || r.level === "mid") $("#help").classList.add("hl-box");
      const res = $("#ck-result"), top = res.getBoundingClientRect().top;
      if (top < 0 || top > window.innerHeight - 80) res.scrollIntoView({ behavior: "smooth", block: "start" });
    };

    // ----- online link check: only the links go to our server (Google Web Risk + domain age) -----
    async function onlineLinks(r) {
      const box = $("#ck-links-online"), run = ++linkRun;
      box.innerHTML = "";
      const urls = [...new Set(r.links.filter((L) => !L.official).map((L) => L.text))].slice(0, 8);
      if (!urls.length || !(await apiUp)) return;
      box.innerHTML = `<p class="hint">${esc(I.lc_checking)}</p>`;
      try {
        const res = await fetch(api + "/links", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ urls }) });
        if (!res.ok) throw new Error();
        const { links } = await res.json();
        if (run !== linkRun) return;
        let bad = false;
        const rows = links.map((x) => {
          const notes = [];
          if (x.threats && x.threats.length) { bad = true; notes.push(`<b class="bad-t">${esc(fill(I.lc_threat, { t: x.threats.map((t) => (I.t_threat || {})[t] || t).join(", ") }))}</b>`); }
          if (x.age_days != null && x.age_days < 30) { bad = true; notes.push(`<b class="bad-t">${esc(fill(I.lc_new, { n: x.age_days }))}</b>`); }
          else if (x.age_days != null && x.age_days < 180) notes.push(esc(fill(I.lc_newish, { n: x.age_days })));
          if (!notes.length && x.threats) notes.push(`<span class="ok-t">${esc(I.lc_ok)}</span>`);
          return notes.length ? `<li><code>${esc(x.host)}</code> – ${notes.join(" · ")}</li>` : "";
        }).join("");
        box.innerHTML = (bad ? `<div class="verdict bad">${esc(I.lc_up)}</div>` : "") + (rows ? `<ul class="ck-links">${rows}</ul>` : "") + `<p class="hint">${esc(I.lc_note)}</p>`;
        if (bad) { last.online = "bad"; $("#help").classList.add("hl-box"); }
      } catch { box.innerHTML = ""; }
    }

    // ----- feedback: scam or genuine? Sends only the result level and rule names, never the text -----
    function feedbackBox(r) {
      const box = $("#ck-fb");
      apiUp.then((ok) => {
        if (!ok) return;
        box.hidden = false;
        box.innerHTML = `<span>${esc(I.fb_q)}</span> <button type="button" class="chip" data-a="scam">${esc(I.fb_scam)}</button> <button type="button" class="chip" data-a="legit">${esc(I.fb_legit)}</button>`;
        box.querySelectorAll("button").forEach((b) => (b.onclick = () => {
          const keys = r.signals.map((x) => x.key).concat(r.links.flatMap((L) => L.issues.map((i) => "link_" + i.k)), r.sender.issues.map((i) => "sender_" + i.k));
          fetch(api + "/feedback", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ answer: b.dataset.a, level: r.level, keys, lang }) }).catch(() => {});
          box.innerHTML = `<span class="hint">${esc(I.fb_thanks)}</span>`;
        }));
      });
    }

    // text handed over from the home page (sessionStorage, never in the address)
    try {
      const handed = sessionStorage.getItem("ckText");
      if (handed) { sessionStorage.removeItem("ckText"); $("#ck-text").value = handed; $("#ck-btn").click(); }
    } catch {}
    if (location.hash === "#img") { const lb = document.querySelector('label[for="ck-img"]'); if (lb) { lb.scrollIntoView({ block: "center" }); lb.classList.add("pulse"); } }

    // ----- screenshot: text recognition on the device (tesseract.js, self-hosted) -----
    $("#ck-img").onchange = async (ev) => {
      const f = ev.target.files && ev.target.files[0];
      if (!f) return;
      if (last) { resetResults(); last = null; }
      const st = $("#ck-ocr");
      st.textContent = fill(I.ck_img_loading, { p: 0 });
      try {
        imageData = await shrink(f);
        $("#ai-img-row").hidden = false;
        if (!window.Tesseract) await new Promise((ok, no) => { const sc = document.createElement("script"); sc.src = P + "assets/ocr/tesseract.min.js"; sc.onload = ok; sc.onerror = no; document.head.appendChild(sc); });
        const base = new URL(P + "assets/ocr/", location.href).href;
        const L3 = { en: "eng", de: "deu", fr: "fra", it: "ita", es: "spa" };
        const langs = [...new Set([L3[lang] || "eng", "eng"])];
        const w = await window.Tesseract.createWorker(langs, 1, {
          workerPath: base + "worker.min.js", corePath: base, langPath: base + "lang", gzip: true,
          logger: (m) => { if (m.status === "recognizing text") st.textContent = fill(I.ck_img_loading, { p: Math.round(m.progress * 100) }); },
        });
        const { data } = await w.recognize(f);
        await w.terminate();
        const txt = (data.text || "").replace(/[ \t]+\n/g, "\n").trim();
        if (!txt) throw new Error("empty");
        $("#ck-text").value = ($("#ck-text").value.trim() ? $("#ck-text").value.trim() + "\n\n" : "") + txt;
        st.textContent = I.ck_img_done;
      } catch (e) { st.textContent = I.ck_img_fail; }
    };
    // smaller JPEG copy, used only if the visitor sends it to the paid AI check
    function shrink(file) {
      return new Promise((ok, no) => {
        const img = new Image(), u = URL.createObjectURL(file);
        img.onload = () => {
          const k = Math.min(1, 1400 / Math.max(img.width, img.height));
          const c = document.createElement("canvas");
          c.width = Math.round(img.width * k); c.height = Math.round(img.height * k);
          c.getContext("2d").drawImage(img, 0, 0, c.width, c.height);
          URL.revokeObjectURL(u);
          ok(c.toDataURL("image/jpeg", 0.82));
        };
        img.onerror = no;
        img.src = u;
      });
    }

    // ----- help: report links for the visitor's country -----
    const sel = $("#hp-country"), RC = reports.countries || {};
    const codes = Object.keys(RC).filter((c) => !c.startsWith("_"));
    const CN = window.CNAMES || (window.cwData && cwData("CNAMES")) || {};
    sel.innerHTML = codes.map((c) => `<option value="${c}">${esc(CN[c] || c)}</option>`).join("") + `<option value="_default">…</option>`;
    sel.value = codes.includes(country) ? country : "_default";
    const drawReport = () => {
      const l = RC[sel.value] || RC._default || [];
      $("#hp-links").innerHTML = l.map((x) => `<li>${x.url ? `<a href="${esc(x.url)}" target="_blank" rel="noopener">${esc((x.names && x.names[lang]) || x.name)}</a>` : esc(I.hp_none)}${x.police && x.url ? ` <span class="hint">(${esc(I.hp_police)})</span>` : ""}</li>`).join("");
    };
    sel.onchange = () => { drawReport(); try { localStorage.setItem("myCountry", sel.value === "_default" ? "" : sel.value); } catch {} };
    drawReport();

    // ----- AI check (free or paid) -----
    if (!api) return;
    const free = (A.mode || "free") === "free";
    const n = A.packSize || 5;
    $("#ai-buy1").textContent = fill(I.ai_buy1, { p: A.priceSingle || "" });
    $("#ai-buy5").textContent = fill(I.ai_buy5, { n, p: A.pricePack || "" });
    $("#ai-pack-note").textContent = fill(I.ai_pack_note, { n });
    const msg = (t) => { $("#ai-msg").textContent = t || ""; };
    if (free) {
      // free mode: one button, e-mail optional, no payment, no codes
      $("#ai-p").textContent = I.ai_free_p;
      $("#ai-email-l").textContent = I.ai_email_opt;
      $("#ai-consent-t").textContent = fill(I.ai_consent_free, { b: S.brand || "" });
      $("#ai-free").textContent = I.ai_free_btn;
      document.querySelector(".ai-free").hidden = false;
      document.querySelector(".ai-buy").hidden = true;
      document.querySelector(".ai-code-box").hidden = true;
      $("#ai-pack-note").hidden = true;
      // no e-mail service configured -> hide the optional e-mail field instead of promising a copy
      health.then((h) => { if (!(h && h.mail)) { $("#ai-email-l").hidden = true; $("#ai-email").hidden = true; $("#ai-email").value = ""; } });
    }
    const payload = () => {
      const text = $("#ck-text").value.trim();
      const email = $("#ai-email").value.trim();
      if (!text && !imageData) return msg(I.ai_need_text);
      if ((!free || email) && !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) return msg(I.ai_need_email);
      if (!$("#ai-consent").checked) return msg(I.ai_need_consent);
      const r = last && last.text === text ? last.r : (text ? window.ScamCore.analyze(text, { _prepped: brands, sender: $("#ck-sender").value, country }) : null);
      return {
        text: text.slice(0, 6000), sender: $("#ck-sender").value.slice(0, 200), email, lang,
        image: imageData && $("#ai-img").checked ? imageData : null,
        local: r ? { level: r.level, findings: r.signals.map((x) => x.key).concat(r.links.flatMap((L) => L.issues.map((i) => i.k + (i.brand ? ":" + i.brand : "")))) } : null,
      };
    };
    const post = (path, body) => fetch(api + path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }).then(async (r) => ({ ok: r.ok, status: r.status, j: await r.json().catch(() => ({})) }));
    document.querySelectorAll(".ai-buy button").forEach((btn) => (btn.onclick = async () => {
      const b = payload();
      if (!b) return;
      b.pack = +btn.dataset.pack;
      b.return_url = location.origin + location.pathname;
      msg(I.ai_redirect);
      try {
        const r = await post("/checkout", b);
        if (!r.ok || !r.j.url) throw new Error(r.j.error || "checkout");
        location.href = r.j.url;
      } catch { msg(I.ai_err); }
    }));
    // invisible bot check (Cloudflare Turnstile), only when a site key is configured
    let tsToken = null;
    if (A.turnstileSiteKey) {
      window.cwTurnstile = () => window.turnstile.render("#ai-ts", { sitekey: A.turnstileSiteKey, size: "flexible", appearance: "interaction-only", callback: (t) => (tsToken = t), "expired-callback": () => (tsToken = null), "error-callback": () => { tsToken = null; msg(I.ai_bot); return true; } });
      const sc = document.createElement("script");
      sc.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?onload=cwTurnstile&render=explicit";
      sc.async = true;
      document.head.appendChild(sc);
    }
    $("#ai-free").onclick = async () => {
      const b = payload();
      if (!b) return;
      b.turnstile = tsToken;
      if (A.turnstileSiteKey && !tsToken) return msg(I.ai_bot);
      const run = ++aiRun;
      $("#ai-result").innerHTML = "";
      msg(I.ai_wait);
      $("#ai-free").disabled = true;
      try {
        const r = await post("/free", b);
        if (A.turnstileSiteKey && window.turnstile) { window.turnstile.reset("#ai-ts"); tsToken = null; }
        if (run !== aiRun) return; // the visitor started over with another message meanwhile
        if (r.status === 429) return msg(I.ai_limit);
        if (r.status === 403) return msg(I.ai_bot);
        if (r.status === 503) return msg(I.ai_busy);
        if (!r.ok) throw new Error();
        msg("");
        $("#ai-left").textContent = fill(I.ai_left_today, { n: r.j.left_today });
        renderAI(r.j);
      } catch { if (run === aiRun) msg(I.ai_err_free); } finally { if (run === aiRun) $("#ai-free").disabled = false; }
    };
    $("#ai-redeem").onclick = async () => {
      const b = payload();
      if (!b) return;
      b.code = $("#ai-code").value.trim();
      const run = ++aiRun;
      $("#ai-result").innerHTML = "";
      msg(I.ai_wait);
      try {
        const r = await post("/redeem", b);
        if (run !== aiRun) return;
        if (r.status === 402 || r.j.error === "code") return msg(I.ai_code_bad);
        if (!r.ok) throw new Error();
        msg(""); renderAI(r.j);
      } catch { if (run === aiRun) msg(I.ai_err); }
    };
    function renderAI(j) {
      const x = j.result || {};
      if (window.cwTrack) cwTrack("ai", x.verdict || "?");
      const cls = { scam: "bad", likely_scam: "bad", unclear: "warn", likely_legit: "ok" }[x.verdict] || "warn";
      const list = (h, a) => (a && a.length ? `<h3>${esc(h)}</h3><ul>${a.map((s) => `<li>${esc(s)}</li>`).join("")}</ul>` : "");
      $("#ai-result").innerHTML = `<h3>${esc(I.ai_res_h)}</h3><div class="verdict ${cls}">${esc((I.ai_v || {})[x.verdict] || x.verdict || "")} <span class="hint">· ${esc(fill(I.ai_conf, { n: x.confidence ?? "–" }))}</span></div>
<p>${esc(x.summary || "")}</p>${list(I.ai_flags, x.red_flags)}${list(I.ai_good, x.legit_signs)}${list(I.ai_todo, x.what_to_do)}
${j.code ? `<div class="todo"><b>${esc(fill(I.ai_code_issued, { n: j.left, c: "\u0001" })).replace("\u0001", `<span class="nowrap">${esc(j.code)}</span>`)}</b></div>` : ""}${!j.code && j.left != null ? `<p class="hint">${esc(fill(I.ai_left, { n: j.left }))}</p>` : ""}
${j.email ? `<p class="hint">${esc(fill(I.ai_emailed, { e: j.email }))}</p>` : ""}<p class="hint">${esc(I.ai_disclaimer)}</p>`;
      $("#ai").scrollIntoView({ behavior: "smooth", block: "start" });
    }
    // back from the payment page: ?ai=<job id>
    const job = new URLSearchParams(location.search).get("ai");
    if (job) {
      showAI();
      msg(I.ai_wait_pay);
      $("#ai").scrollIntoView({ block: "start" });
      for (let i = 0; i < 50; i++) {
        try {
          const r = await fetch(`${api}/result?job=${encodeURIComponent(job)}`).then((x) => x.json());
          if (r.status === "done") { msg(""); renderAI(r); break; }
          if (r.status === "error") { msg(I.ai_err); break; }
          if (r.status === "processing") msg(I.ai_wait);
        } catch {}
        await new Promise((ok) => setTimeout(ok, 3000));
        if (i === 49) msg(I.ai_err);
      }
    }
  }

  // ---------- personal risk check ----------
  async function riskCheck() {
    const { inc } = await loadData();
    const orgs = [...new Set(inc.map((x) => x.org).filter(Boolean))].sort((a, b) => a.localeCompare(b));
    const chosen = store.get("riskPicks", []);
    const render = () => {
      store.set("riskPicks", chosen);
      if (!chosen.length) { $("#rk-result").innerHTML = ""; return; }
      const hit = chosen.map((o) => [o, inc.filter((x) => x.org === o || (x.org || "").toLowerCase().includes(o.toLowerCase()))]).filter(([, l]) => l.length);
      if (!hit.length) { $("#rk-result").innerHTML = `<div class="verdict ok">${esc(I.rk_none)}</div>`; return; }
      const tasks = [];
      hit.forEach(([o, l]) => l.forEach((x) => (x.impact || []).forEach((i) => {
        const k = i === 0 ? "password" : i === 1 ? "bank" : i === 2 || i === 3 ? "id" : "phish";
        const t = I.rk_tasks[k].replace("{x}", o);
        if (!tasks.includes(t)) tasks.push(t);
      })));
      hit.forEach(([o]) => { const t = I.rk_tasks.phish.replace("{x}", o); if (!tasks.includes(t)) tasks.push(t); });
      $("#rk-result").innerHTML = `<p class="verdict warn">${esc(I.rk_found.replace("{n}", hit.length).replace("{t}", chosen.length))}</p>` +
        hit.map(([o, l]) => `<div class="rk-org"><b>${esc(o)}</b><ul>${l.map((x) => `<li><a href="${href(x)}">${esc(x.title)}</a> <span class="hint">${esc(x.date)}</span></li>`).join("")}</ul></div>`).join("") +
        `<div class="todo"><h2>${esc(I.rk_todo)}</h2><ul class="tasks">${tasks.map((t, n) => `<li><label><input type="checkbox" data-t="${n}"> ${esc(t)}</label></li>`).join("")}</ul></div>`;
      const done = store.get("riskDone", {});
      document.querySelectorAll(".tasks input").forEach((c) => { c.checked = !!done[c.parentElement.textContent.trim()]; c.onchange = () => { done[c.parentElement.textContent.trim()] = c.checked; store.set("riskDone", done); }; });
    };
    const add = picker($("#rk-picker"), orgs, chosen, render);
    // Swiss cases with personal data first (newest first), then big breaches elsewhere
    const withData = inc.filter((x) => (x.data_types || []).length).sort((a, b) => String(b.date).localeCompare(String(a.date)));
    const popular = [...new Set(withData.filter((x) => x.country === "CH").map((x) => x.org).concat(withData.filter((x) => x.records > 1e6).map((x) => x.org)))].slice(0, 10);
    $("#rk-popular").innerHTML = `<span class="hint">${esc(I.rk_suggest)}</span> ` + popular.map((o) => `<button type="button" class="chip">${esc(o)}</button>`).join("");
    $("#rk-popular").querySelectorAll(".chip").forEach((b) => (b.onclick = () => add(b.textContent)));
    $("#rk-clear").onclick = () => { chosen.length = 0; store.set("riskDone", {}); render(); $("#rk-picker .chips").innerHTML = ""; };
    render();
  }

  // ---------- alert signup (Buttondown or any provider with tag fields) ----------
  async function alerts() {
    const [{ inc }, br] = await Promise.all([loadData(), fetch(`${P}data/brands.json`).then((r) => r.json()).catch(() => ({ items: [] }))]);
    // companies already in the tracker plus well-known brands people often use
    const names = inc.map((x) => x.org).concat((br.items || []).flatMap((b) => (b.names || []).filter((n) => !n.includes("."))));
    const orgs = [...new Set(names.filter(Boolean))].sort((a, b) => a.localeCompare(b));
    const chosen = [];
    picker($("#al-picker"), orgs, chosen, () => {}, true);
    $("#al-form").onsubmit = (e) => {
      if (!chosen.length && !$("#al-major").checked && !$("#al-weekly").checked) { e.preventDefault(); $("#al-msg").textContent = I.al_need; return; }
      if (!S.newsletterAction) { e.preventDefault(); $("#al-msg").textContent = I.al_soon; return; }
      const f = $("#al-form");
      f.action = S.newsletterAction;
      f.querySelectorAll("input[name=tag]").forEach((x) => x.remove());
      const tags = chosen.map((o) => "company-" + slug(o)).concat($("#al-major").checked ? ["major"] : [], $("#al-weekly").checked ? ["weekly"] : [], ["lang-" + lang]);
      tags.forEach((t) => { const h = document.createElement("input"); h.type = "hidden"; h.name = "tag"; h.value = t; f.appendChild(h); });
    };
  }

  const page = document.body.dataset.tool;
  if (page === "scam") scamChecker();
  if (page === "risk") riskCheck();
  if (page === "alerts") alerts();
})();
