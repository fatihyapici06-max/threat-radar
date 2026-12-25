// Company check page and incidents page: company search, your-country-first list, filters, map.
// The page is already fully rendered by the build; this only adds interaction.
(() => {
  const I = window.I18N || {};
  const $ = (s) => document.querySelector(s);
  const lang = document.body.dataset.lang || "de";
  const P = document.body.dataset.prefix || "";
  const root = P + (lang === "de" ? "" : lang + "/");
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const BIG = { de: [" Mrd.", " Mio."], fr: [" Mrd", " mio"], it: [" mrd", " mln"], en: [" bn", " M"] }[lang] || [" bn", " M"];
  const dec = (x) => (lang === "en" ? x.toFixed(1) : x.toFixed(1).replace(".", ","));
  const fmtN = (n) => (n >= 1e9 ? dec(n / 1e9) + BIG[0] : n >= 1e6 ? dec(n / 1e6) + BIG[1] : Number(n).toLocaleString("de-CH"));
  const locale = { en: "en-GB", de: "de-CH", fr: "fr-CH", it: "it-CH", es: "es-ES" }[lang];
  let names; try { names = new Intl.DisplayNames([locale], { type: "region" }); } catch { names = { of: (c) => c }; }
  const cname = (c) => { try { return names.of(c); } catch { return c; } };
  const dfmt = (iso) => new Date(iso + "T12:00:00").toLocaleDateString(locale, { day: "numeric", month: "short", year: "numeric" });
  const daysAgo = (iso) => (Date.now() - new Date(iso + "T12:00:00")) / 864e5;
  const sector = (s) => (I.sectors_map || {})[s] || s;

  // Visitor's country: saved choice, else browser region (de-CH), else time zone.
  const TZ = { "Europe/Zurich": "CH", "Europe/Berlin": "DE", "Europe/Vienna": "AT", "Europe/Paris": "FR", "Europe/Rome": "IT", "Europe/Madrid": "ES", "Europe/London": "GB", "Europe/Dublin": "IE", "Europe/Amsterdam": "NL", "Europe/Brussels": "BE", "Europe/Luxembourg": "LU", "Europe/Stockholm": "SE", "Europe/Oslo": "NO", "Europe/Copenhagen": "DK", "Europe/Helsinki": "FI", "Europe/Warsaw": "PL", "Europe/Prague": "CZ", "Europe/Lisbon": "PT", "America/New_York": "US", "America/Chicago": "US", "America/Denver": "US", "America/Los_Angeles": "US", "America/Phoenix": "US", "America/Toronto": "CA", "America/Vancouver": "CA", "America/Mexico_City": "MX", "America/Lima": "PE", "America/Bogota": "CO", "America/Santiago": "CL", "America/Argentina/Buenos_Aires": "AR", "America/Sao_Paulo": "BR", "Australia/Sydney": "AU", "Australia/Melbourne": "AU", "Australia/Brisbane": "AU", "Australia/Perth": "AU", "Pacific/Auckland": "NZ", "Asia/Tokyo": "JP", "Asia/Seoul": "KR", "Asia/Taipei": "TW", "Asia/Singapore": "SG", "Asia/Hong_Kong": "HK", "Asia/Kolkata": "IN" };
  function guessCountry() {
    try { const s = localStorage.getItem("myCountry"); if (s !== null) return s; } catch {}
    if (lang !== "en") return "CH"; // German, French and Italian editions: Switzerland first
    for (const l of navigator.languages || []) { const m = /-([A-Z]{2})$/.exec(l); if (m) return m[1]; }
    try { return TZ[Intl.DateTimeFormat().resolvedOptions().timeZone] || ""; } catch { return ""; }
  }

  let ALL = [], shown = 10, MY = "";
  const F = { q: "", status: "", type: "", country: "", data: false, month: "", sector: "" };

  function card(x) {
    const href = `${x.tr === false ? P + "en/" : root}incident/${encodeURIComponent(x.id)}.html`;
    const facts = [esc(dfmt(x.date)), esc(cname(x.country)), esc(sector(x.sector)), esc(I.type[x.type] || x.type)];
    if (x.actor) facts.push(`${esc(I.actor)}: <b>${esc(x.actor)}</b>`);
    if (x.records) facts.push(`${esc(I.records)}: <b>${fmtN(x.records)}</b>`);
    const tips = [...(x.advice || []).slice(0, 3), ...(x.impact || []).map((i) => I.impact[i]).slice(0, x.advice?.length ? 1 : 3)].slice(0, 4);
    return `<article class="inc"><div class="inc-top"><span class="badge ${esc(x.status)}">${esc(I.status[x.status])}</span>
      <span class="meter">${esc(I.certainty)} <b><i style="width:${+x.confidence}%"></i></b> ${+x.confidence}</span><span>· ${esc(I.sources_n.replace("{n}", x.n_src))}</span></div>
      <h3><a href="${href}">${esc(x.title)}</a></h3><div class="facts">${facts.map((f) => `<span>${f}</span>`).join("")}</div>
      <p>${esc(x.summary)}</p>${tips.length ? `<div class="todo small"><b>${esc(I.todo)}</b><ul>${tips.map((t) => `<li>${esc(t)}</li>`).join("")}</ul></div>` : ""}
      <div class="srcs"><a href="${href}">${esc(I.full)}</a></div></article>`;
  }

  const filtered = () => {
    const q = F.q.toLowerCase();
    return ALL.filter((x) => (!F.status || x.status === F.status) && (!F.type || x.type === F.type) && (!F.country || x.country === F.country) && (!F.sector || x.sector === F.sector) &&
      (!F.data || (x.data_types || []).length) && (!F.month || x.date.startsWith(F.month)) && (!q || [x.org, x.title, x.summary, x.actor, x.sector, sector(x.sector), cname(x.country)].join(" ").toLowerCase().includes(q)));
  };

  function renderList() {
    let list = filtered();
    const plain = !F.q && !F.status && !F.type && !F.country && !F.data && !F.month && !F.sector;
    if ($("#f-reset")) $("#f-reset").hidden = plain;
    let html = "";
    if (plain && MY && list.some((x) => x.country === MY)) {
      const mine = list.filter((x) => x.country === MY), rest = list.filter((x) => x.country !== MY);
      // Your country first, but never more than the page size: about half yours, half the rest of the world.
      const nMine = Math.min(mine.length, rest.length ? Math.max(5, shown - 5) : shown), nRest = Math.max(0, shown - nMine);
      const nearLbl = MY === "CH" && { de: "In der Schweiz", fr: "En Suisse", it: "In Svizzera" }[lang] || I.near.replace("{country}", cname(MY));
      html = `<h3 class="sect">${esc(nearLbl)}</h3>` + mine.slice(0, nMine).map(card).join("") +
        (rest.length && nRest ? `<h3 class="sect">${esc(I.rest)}</h3>` + rest.slice(0, nRest).map(card).join("") : "");
      $("#more").hidden = nMine >= mine.length && nRest >= rest.length;
    } else {
      html = list.slice(0, shown).map(card).join("") || `<p class="hint">${esc(I.no_match)}</p>`;
      $("#more").hidden = list.length <= shown;
    }
    $("#incident-list").innerHTML = html;
    $("#inc-count").textContent = I.n_of.replace("{n}", Math.min(list.length, shown)).replace("{t}", ALL.length);
    document.querySelectorAll("#map-box .c").forEach((p) => p.classList.toggle("sel", p.id === "c-" + F.country));
  }

  function hero() {
    const show = () => {
      const q = $("#hq").value.trim().toLowerCase();
      if (q.length < 2) { $("#hero-result").innerHTML = ""; return; }
      const hits = ALL.filter((x) => [x.org, x.title].join(" ").toLowerCase().includes(q));
      $("#hero-result").innerHTML = hits.length ? `<p class="hit-line">${esc(I.n_found.replace("{n}", hits.length))}</p>` + hits.slice(0, 3).map(card).join("")
        : `<p class="hit-line">${I.no_hit.replace("{q}", esc($("#hq").value))}</p>`;
    };
    $("#hq").addEventListener("input", show);
    const pre = new URLSearchParams(location.search).get("q");
    if (pre) { $("#hq").value = pre.slice(0, 80); show(); }
    // anonymous statistics: was the company found? (search term only when nothing was found, to learn what is missing)
    let st;
    $("#hq").addEventListener("input", () => { clearTimeout(st); st = setTimeout(() => {
      const q = $("#hq").value.trim().toLowerCase();
      if (q.length < 3 || !window.cwTrack) return;
      const hit = ALL.some((x) => [x.org, x.title].join(" ").toLowerCase().includes(q));
      cwTrack("search", hit ? "found" : "missing:" + q.slice(0, 40));
    }, 1500); });
    // put companies from the visitor's own country first
    const home = new Set(ALL.filter((x) => x.country === MY).map((x) => x.org));
    const wrap = $(".recent-chips");
    if (wrap && home.size) {
      const local = ALL.filter((x) => x.country === MY && x.org && (x.data_types || []).length).slice(0, 6).map((x) => x.org);
      const chips = [...wrap.querySelectorAll(".chip")];
      local.reverse().forEach((o) => { const c = chips.find((b) => b.dataset.org === o); if (c) wrap.querySelector(".hint").after(c); else { const b = document.createElement("button"); b.className = "chip"; b.dataset.org = o; b.textContent = o; wrap.querySelector(".hint").after(b); } });
    }
    document.querySelectorAll(".recent-chips .chip").forEach((b) => (b.onclick = () => { $("#hq").value = b.dataset.org; show(); }));
    const q = new URLSearchParams(location.search).get("q");
    if (q) { $("#hq").value = q; show(); }
  }

  function countrySelect() {
    const sel = $("#my-country");
    if (!sel) return;
    if (MY && ![...sel.options].some((o) => o.value === MY)) sel.insertAdjacentHTML("beforeend", `<option value="${esc(MY)}">${esc(cname(MY))}</option>`);
    sel.value = MY;
    sel.onchange = () => { MY = sel.value; try { localStorage.setItem("myCountry", MY); } catch {} shown = 20; if ($("#incident-list")) renderList(); };
  }

  function filters() {
    const on = (id, ev, fn) => $(id).addEventListener(ev, () => { fn(); shown = 20; renderList(); });
    on("#q", "input", () => (F.q = $("#q").value));
    on("#f-status", "change", () => (F.status = $("#f-status").value));
    on("#f-type", "change", () => (F.type = $("#f-type").value));
    on("#f-month", "change", () => (F.month = $("#f-month").value));
    if ($("#f-sector")) on("#f-sector", "change", () => (F.sector = $("#f-sector").value));
    if ($("#f-reset")) on("#f-reset", "click", () => {
      Object.assign(F, { q: "", status: "", type: "", month: "", sector: "", data: false });
      ["#q", "#f-status", "#f-type", "#f-month", "#f-sector"].forEach((id) => $(id) && ($(id).value = ""));
      $("#f-data").setAttribute("aria-pressed", "false");
    });
    on("#f-data", "click", () => { F.data = !F.data; $("#f-data").setAttribute("aria-pressed", String(F.data)); });
    $("#more").onclick = () => { shown += 20; renderList(); };
  }

  async function map() {
    const box = $("#map-box");
    try {
      const [svg, cent] = await Promise.all([fetch(P + "assets/world.svg").then((r) => r.text()), fetch(P + "assets/centroids.json").then((r) => r.json())]);
      box.innerHTML = svg;
      const counts = {};
      ALL.forEach((x) => (counts[x.country] = (counts[x.country] || 0) + 1));
      const max = Math.max(1, ...Object.values(counts));
      for (const [c, n] of Object.entries(counts)) {
        const p = box.querySelector("#c-" + c);
        const t = Math.sqrt(n / max);
        if (p) { p.style.fill = `rgb(${Math.round(255 - 30 * t)},${Math.round(215 - 155 * t)},${Math.round(205 - 150 * t)})`; p.classList.add("hit"); p.querySelector("title").textContent = `${cname(c)}: ${n}`; }
      }
      box.querySelectorAll(".c.hit").forEach((p) => (p.onclick = () => {
        const c = p.id.slice(2); F.country = F.country === c ? "" : c; shown = 20; renderList();
        $("#incidents").scrollIntoView({ behavior: "smooth" });
      }));
      // gentle pulse where incidents were reported in the last 3 days (also for tiny countries like CH)
      const recent = [...new Set(ALL.filter((x) => daysAgo(x.date) <= 3).map((x) => x.country))].filter((c) => cent[c]);
      const svgEl = box.querySelector("svg"), NS = "http://www.w3.org/2000/svg";
      if (recent.length && !matchMedia("(prefers-reduced-motion: reduce)").matches) {
        recent.forEach((c, i) => {
          const dot = document.createElementNS(NS, "circle");
          dot.setAttribute("cx", cent[c][0]); dot.setAttribute("cy", cent[c][1]); dot.setAttribute("r", 4);
          dot.setAttribute("class", "ping"); dot.style.animationDelay = (i * 0.37) % 2 + "s";
          svgEl.appendChild(dot);
        });
      }
    } catch { box.textContent = ""; }
  }

  async function main() {
    if (!$("#hq") && !$("#incident-list")) return; // home page: nothing to load
    try {
      const r = await fetch(`${P}data/incidents.${lang}.json?v=${Math.floor(Date.now() / 300000)}`);
      ALL = (await r.json()).items;
    } catch {
      const n = document.createElement("p"); n.className = "hint"; n.textContent = I.load_err; ($("#incidents") || $("main")).prepend(n);
      return; // the pre-rendered list stays visible
    }
    MY = guessCountry();
    countrySelect();
    if ($("#hq")) hero();
    if ($("#incident-list")) { filters(); renderList(); }
    if ($("#map-box")) map();
  }
  main();
})();

// Home page scam check: hand the text to the checker page without putting it in the address.
(function () {
  const f = document.getElementById("home-ck");
  if (!f) return;
  f.addEventListener("submit", (ev) => {
    const t = document.getElementById("home-text").value.trim();
    ev.preventDefault();
    if (!t) return;
    try { sessionStorage.setItem("ckText", t); } catch (e) {}
    location.href = f.getAttribute("action");
  });
})();

// Home page scam alerts: short by default, "What to do" opens the full advice.
(function () {
  const lbl = { en: ["What to do →", "Show less"], de: ["Was tun →", "Weniger"], fr: ["Que faire →", "Moins"], it: ["Cosa fare →", "Meno"], es: ["Qué hacer →", "Menos"] }[document.documentElement.lang] || ["What to do →", "Show less"];
  document.querySelectorAll("#scams .scam").forEach((c) => {
    if (!c.querySelector("ul")) return;
    const b = document.createElement("button"); b.className = "more-btn"; b.type = "button"; b.textContent = lbl[0];
    b.onclick = () => { b.textContent = c.classList.toggle("open") ? lbl[1] : lbl[0]; };
    c.appendChild(b);
  });
})();
