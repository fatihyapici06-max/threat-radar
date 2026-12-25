// Interactive map: every incident as a marker (town for Swiss/German/Austrian cases, country centre otherwise).
// Zoom and pan; the list under the map shows the cases in the visible area.
(() => {
  const I = window.MAPI || (window.cwData && cwData("MAPI")) || {};
  const $ = (s) => document.querySelector(s);
  const lang = document.body.dataset.lang || "de";
  const P = document.body.dataset.prefix || "";
  const root = P + (lang === "de" ? "" : lang + "/");
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const locale = { en: "en-GB", de: "de-CH", fr: "fr-CH", it: "it-CH" }[lang] || "de-CH";
  let names; try { names = new Intl.DisplayNames([locale], { type: "region" }); } catch { names = { of: (c) => c }; }
  const cname = (c) => { try { return names.of(c); } catch { return c; } };
  const dfmt = (iso) => new Date(iso + "T12:00:00").toLocaleDateString(locale, { day: "numeric", month: "short", year: "numeric" });
  // Country centres for cases without a town
  const CC = { CH: [46.8, 8.23], DE: [51.1, 10.4], AT: [47.6, 14.1], LI: [47.16, 9.55], FR: [46.6, 2.4], IT: [42.8, 12.6], ES: [40.2, -3.6], GB: [53.0, -1.6], IE: [53.3, -8.0],
    NL: [52.2, 5.5], BE: [50.6, 4.6], LU: [49.8, 6.1], DK: [56.0, 9.5], SE: [62.0, 15.0], NO: [61.0, 9.0], FI: [63.0, 26.0], PL: [52.0, 19.4], CZ: [49.8, 15.5],
    IS: [64.9, -18.6], PT: [39.6, -8.0], US: [39.5, -98.4], CA: [56.0, -100.0], JP: [36.5, 138.4], KR: [36.4, 127.9], HK: [22.35, 114.15], SG: [1.35, 103.82],
    AU: [-25.3, 134.0], NZ: [-41.3, 174.0], AM: [40.1, 45.0], IN: [22.0, 79.0], CN: [35.0, 103.0], BR: [-10.0, -52.0], MX: [23.6, -102.5] };
  const COL = { confirmed: "#c62828", reported: "#ef6c00", claimed: "#7b1fa2", unverified: "#757575", denied: "#455a64", resolved: "#2e7d32" };

  let ALL = [], markers = [], cluster, map;
  const F = { q: "", status: "", type: "", month: "", sector: "" };

  const hash = (s) => { let h = 0; for (const c of s) h = (h * 31 + c.charCodeAt(0)) | 0; return h; };
  function pos(x) {
    if (x.place && x.place.lat) return [x.place.lat, x.place.lon];
    const c = CC[x.country]; if (!c) return null;
    const h = hash(x.id); // spread cases with only a country a little, so they don't sit on one point
    return [c[0] + ((h % 100) / 100 - 0.5) * 1.2, c[1] + (((h >> 8) % 100) / 100 - 0.5) * 1.6];
  }
  const href = (x) => `${x.tr === false ? P + "en/" : root}incident/${encodeURIComponent(x.id)}.html`;
  const where = (x) => (x.place ? `${esc(x.place.name)}, ${esc(cname(x.country))}` : `${esc(cname(x.country))} <span class="hint">(${esc(I.no_town)})</span>`);

  function popup(x) {
    return `<div class="mp"><span class="badge ${esc(x.status)}">${esc(I.status[x.status])}</span>
      <b><a href="${href(x)}">${esc(x.title)}</a></b>
      <div class="hint">${esc(dfmt(x.date))} · ${where(x)}</div>
      <p>${esc((x.summary || "").slice(0, 220))}${(x.summary || "").length > 220 ? "…" : ""}</p>
      <a href="${href(x)}">${esc(I.full)}</a></div>`;
  }

  const pass = (x) => {
    const q = F.q.toLowerCase();
    return (!F.status || x.status === F.status) && (!F.type || x.type === F.type) && (!F.month || x.date.startsWith(F.month)) && (!F.sector || x.sector === F.sector) &&
      (!q || [x.org, x.title, x.summary, x.place?.name, cname(x.country)].join(" ").toLowerCase().includes(q));
  };

  function draw() {
    cluster.clearLayers();
    markers = [];
    for (const x of ALL) {
      if (!pass(x)) continue;
      const p = pos(x); if (!p) continue;
      const icon = L.divIcon({ className: "mk", html: `<i style="background:${COL[x.status] || "#c62828"}"></i>`, iconSize: [16, 16] });
      const m = L.marker(p, { icon, title: x.title }).bindPopup(popup(x), { maxWidth: 320 });
      m._x = x; markers.push(m);
    }
    cluster.addLayers(markers);
    list();
  }

  function list() {
    if (!$("#map-list")) return; // small map on the home page has no list
    const b = map.getBounds();
    const inView = markers.filter((m) => b.contains(m.getLatLng())).map((m) => m._x).sort((a, b) => (a.date < b.date ? 1 : -1));
    $("#map-count").textContent = I.in_view.replace("{n}", inView.length).replace("{t}", markers.length);
    $("#map-list").innerHTML = inView.slice(0, 30).map((x) =>
      `<li><a href="${href(x)}"><b>${esc(x.title)}</b></a><span class="hint">${esc(dfmt(x.date))} · ${where(x)} · <span class="badge ${esc(x.status)}">${esc(I.status[x.status])}</span></span></li>`).join("")
      || `<li class="hint">${esc(I.none)}</li>`;
    $("#map-more").hidden = inView.length <= 30;
  }

  const VIEWS = { ch: [[45.8, 5.9], [47.85, 10.5]], dach: [[45.7, 5.8], [55.1, 17.2]], eu: [[35, -11], [62, 30]], world: [[-45, -130], [65, 150]] };

  async function main() {
    if (!window.L) { $("#map").textContent = I.load_err; return; }
    // On the home page the map is small: no wheel zoom (so the page keeps scrolling) and, on phones, no one-finger dragging
    map = L.map("map", { scrollWheelZoom: !I.mini, dragging: !(I.mini && L.Browser.mobile), tap: !(I.mini && L.Browser.mobile), worldCopyJump: true });
    L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", {
      maxZoom: 18, attribution: '&copy; <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noopener">OpenStreetMap</a>',
    }).addTo(map);
    cluster = L.markerClusterGroup({ showCoverageOnHover: false, maxClusterRadius: 45, spiderfyOnMaxZoom: true });
    map.addLayer(cluster);
    if (window.innerWidth < 640 && lang !== "en") map.setView([46.8, 8.25], 7);
    else map.fitBounds(VIEWS[lang === "en" ? "dach" : "ch"]);
    map.on("moveend", list);
    document.querySelectorAll("[data-view]").forEach((b) => (b.onclick = () => map.fitBounds(VIEWS[b.dataset.view])));
    try {
      const r = await fetch(`${P}data/incidents.${lang}.json?v=${Math.floor(Date.now() / 300000)}`);
      ALL = (await r.json()).items;
    } catch { ($("#map-count") || $("#map")).textContent = I.load_err; return; }
    const on = (id, ev, fn) => $(id) && $(id).addEventListener(ev, () => { fn(); draw(); });
    on("#m-q", "input", () => (F.q = $("#m-q").value));
    on("#m-status", "change", () => (F.status = $("#m-status").value));
    on("#m-type", "change", () => (F.type = $("#m-type").value));
    on("#m-month", "change", () => (F.month = $("#m-month").value));
    if ($("#m-sector")) on("#m-sector", "change", () => (F.sector = $("#m-sector").value));
    draw();
  }
  main();
})();
