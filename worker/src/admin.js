// Private statistics page for the site owner: ai.cyber-warning.ch/admin
// Protection: Cloudflare Access must sit in front of /admin (only the owner's e-mail allowed).
// This code checks the Access token again itself, so the page stays closed even if Access is switched off.
//
// Settings (wrangler.toml [vars]): ACCESS_TEAM ("<team>.cloudflareaccess.com"), ACCESS_AUD (application audience tag),
//   ADMIN_EMAILS (comma list), CF_ACCOUNT_ID, CF_WA_SITE_TAG (Web Analytics site tag), GSC_SITE ("sc-domain:cyber-warning.ch")
// Secrets: CF_ANALYTICS_TOKEN (Account Analytics: Read), GSC_SA_JSON (Google service account key, read-only in Search Console),
//   BING_API_KEY (optional, Bing Webmaster API key)

const b64url = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const b64urlDecode = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
const enc = new TextEncoder();
const iso = (d) => d.toISOString().slice(0, 10);
const daysAgo = (n) => iso(new Date(Date.now() - n * 864e5));

// ---------- access check ----------
let certCache = { at: 0, keys: [] };
export async function accessUser(req, env) {
  const team = (env.ACCESS_TEAM || "").trim(), aud = (env.ACCESS_AUD || "").trim();
  if (!team || !aud) return null; // not configured -> closed
  const tok = req.headers.get("Cf-Access-Jwt-Assertion") || "";
  const parts = tok.split(".");
  if (parts.length !== 3) return null;
  let head, body;
  try { head = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[0]))); body = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[1]))); } catch { return null; }
  if (head.alg !== "RS256") return null;
  if (Date.now() - certCache.at > 3600e3) {
    const r = await fetch(`https://${team}/cdn-cgi/access/certs`);
    if (!r.ok) return null;
    certCache = { at: Date.now(), keys: (await r.json()).keys || [] };
  }
  const jwk = certCache.keys.find((k) => k.kid === head.kid);
  if (!jwk) return null;
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64urlDecode(parts[2]), enc.encode(parts[0] + "." + parts[1]));
  if (!ok) return null;
  const now = Date.now() / 1000;
  if (!body.exp || body.exp < now) return null;
  if (body.iss !== `https://${team}`) return null;
  if (!(Array.isArray(body.aud) ? body.aud : [body.aud]).includes(aud)) return null;
  const allowed = (env.ADMIN_EMAILS || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  const email = String(body.email || "").toLowerCase();
  if (!allowed.length || !allowed.includes(email)) return null;
  return email;
}

// ---------- Google token ----------
async function googleToken(env) {
  const sa = JSON.parse(env.GSC_SA_JSON);
  const now = Math.floor(Date.now() / 1000);
  const head = b64url(enc.encode(JSON.stringify({ alg: "RS256", typ: "JWT" })));
  const claim = b64url(enc.encode(JSON.stringify({ iss: sa.client_email, scope: "https://www.googleapis.com/auth/webmasters.readonly", aud: "https://oauth2.googleapis.com/token", iat: now, exp: now + 3600 })));
  const pem = sa.private_key.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  const key = await crypto.subtle.importKey("pkcs8", Uint8Array.from(atob(pem), (c) => c.charCodeAt(0)), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const sig = b64url(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, enc.encode(head + "." + claim)));
  const r = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: head + "." + claim + "." + sig }),
  });
  const j = await r.json();
  if (!j.access_token) throw new Error(j.error_description || j.error || "google token");
  return j.access_token;
}

// ---------- parameters ----------
const clip = (v, n = 120) => String(v || "").trim().slice(0, n);
const RANGES = { "1": 1, "7": 7, "30": 30, "90": 90 };
function params(sp) {
  const g = (k) => clip(sp.get(k));
  return {
    range: RANGES[sp.get("range")] ? sp.get("range") : "30",
    country: /^[A-Z]{2}$/.test(g("country")) ? g("country") : "",
    notcountry: g("notcountry").split(",").filter((c) => /^[A-Z]{2}$/.test(c)).slice(0, 5),
    path: g("path"), ref: g("ref"), device: g("device"), browser: g("browser"), os: g("os"),
    q: g("q"), page: g("page"), gcountry: /^[a-z]{3}$/.test(g("gcountry")) ? g("gcountry") : "",
    gdevice: ["DESKTOP", "MOBILE", "TABLET"].includes(g("gdevice")) ? g("gdevice") : "",
  };
}

// ---------- Cloudflare Web Analytics (real visitors, bots removed) ----------
const gq = (s) => JSON.stringify(String(s)); // a JSON string is a valid GraphQL string literal
async function cloudflare(env, p) {
  if (!env.CF_ANALYTICS_TOKEN || !env.CF_ACCOUNT_ID || !env.CF_WA_SITE_TAG) return { off: true };
  const tags = env.CF_WA_SITE_TAG.split(",").map((x) => x.trim()).filter(Boolean);
  const days = RANGES[p.range];
  const now = new Date();
  const parts = [`siteTag_in: ${JSON.stringify(tags)}`, "bot: 0"];
  if (days === 1) parts.push(`datetime_geq: ${gq(new Date(now - 864e5).toISOString())}`, `datetime_leq: ${gq(now.toISOString())}`);
  else parts.push(`date_geq: ${gq(daysAgo(days - 1))}`, `date_leq: ${gq(daysAgo(0))}`);
  if (p.country) parts.push(`countryName: ${gq(p.country)}`);
  if (p.notcountry.length) parts.push(`countryName_notin: ${JSON.stringify(p.notcountry)}`);
  if (p.path) parts.push(`requestPath_like: ${gq("%" + p.path.replace(/[%_]/g, "") + "%")}`);
  if (p.ref) parts.push(p.ref === "(direkt)" ? `refererHost: ""` : `refererHost: ${gq(p.ref)}`);
  if (p.device) parts.push(`deviceType: ${gq(p.device)}`);
  if (p.browser) parts.push(`userAgentBrowser: ${gq(p.browser)}`);
  if (p.os) parts.push(`userAgentOS: ${gq(p.os)}`);
  const f = "{ " + parts.join(", ") + " }";
  const tdim = days === 1 ? "datetimeHour" : "date";
  const grp = (alias, dim, limit) => `${alias}: rumPageloadEventsAdaptiveGroups(limit: ${limit}, orderBy: [count_DESC], filter: ${f}) { count sum { visits } dimensions { ${dim} } }`;
  const query = `query($a: String!) { viewer { accounts(filter: { accountTag: $a }) {
    series: rumPageloadEventsAdaptiveGroups(limit: 200, orderBy: [${tdim}_ASC], filter: ${f}) { count sum { visits } dimensions { ${tdim} } }
    ${grp("pages", "requestPath", 50)}
    ${grp("countries", "countryName", 30)}
    ${grp("refs", "refererHost", 30)}
    ${grp("devices", "deviceType", 10)}
    ${grp("browsers", "userAgentBrowser", 15)}
    ${grp("oses", "userAgentOS", 15)}
  } } }`;
  const r = await fetch("https://api.cloudflare.com/client/v4/graphql", {
    method: "POST", headers: { Authorization: "Bearer " + env.CF_ANALYTICS_TOKEN, "Content-Type": "application/json" },
    body: JSON.stringify({ query, variables: { a: env.CF_ACCOUNT_ID } }),
  });
  const j = await r.json().catch(() => ({}));
  const a = j?.data?.viewer?.accounts?.[0];
  if (!a) return { error: (j.errors && j.errors[0] && j.errors[0].message) || "HTTP " + r.status };
  const rows = (list, k) => (list || []).map((x) => ({ k: x.dimensions[k] || (k === "refererHost" ? "(direkt)" : "(unbekannt)"), n: x.count, v: x.sum.visits }));
  return {
    hourly: days === 1,
    series: (a.series || []).map((x) => ({ d: x.dimensions[tdim], n: x.count, v: x.sum.visits })),
    pages: rows(a.pages, "requestPath"), countries: rows(a.countries, "countryName"), refs: rows(a.refs, "refererHost"),
    devices: rows(a.devices, "deviceType"), browsers: rows(a.browsers, "userAgentBrowser"), oses: rows(a.oses, "userAgentOS"),
  };
}

// ---------- Google Search Console ----------
async function google(env, p) {
  if (!env.GSC_SA_JSON) return { off: true };
  try {
    const tok = await googleToken(env);
    const site = encodeURIComponent(env.GSC_SITE || "sc-domain:cyber-warning.ch");
    const days = RANGES[p.range] === 30 ? 28 : RANGES[p.range];
    const hourly = days === 1;
    const filters = [];
    if (p.q) filters.push({ dimension: "query", operator: "contains", expression: p.q });
    if (p.page) filters.push({ dimension: "page", operator: "contains", expression: p.page });
    if (p.gcountry) filters.push({ dimension: "country", operator: "equals", expression: p.gcountry });
    if (p.gdevice) filters.push({ dimension: "device", operator: "equals", expression: p.gdevice });
    // 24 hours: Google's hourly data (last ~10 days); tables then cover today and yesterday (Google counts whole days)
    const q = (dims, rowLimit, state = "all") => fetch(`https://www.googleapis.com/webmasters/v3/sites/${site}/searchAnalytics/query`, {
      method: "POST", headers: { Authorization: "Bearer " + tok, "Content-Type": "application/json" },
      body: JSON.stringify({ startDate: daysAgo(hourly ? 2 : days + 2), endDate: daysAgo(0), dimensions: dims, rowLimit, dataState: state, ...(filters.length ? { dimensionFilterGroups: [{ filters }] } : {}) }),
    }).then((r) => r.json());
    let [byDay, queries, pages, countries, devices] = await Promise.all([hourly ? q(["hour"], 200, "hourly_all") : q(["date"], 120), q(["query"], 100), q(["page"], 50), q(["country"], 30), q(["device"], 5)]);
    let isHourly = hourly && !byDay.error;
    if (hourly && byDay.error) byDay = await q(["date"], 10);
    if (byDay.error) return { error: byDay.error.message };
    if (isHourly) byDay.rows = (byDay.rows || []).filter((x) => Date.parse(x.keys[0]) >= Date.now() - 864e5);
    const row = (x) => ({ k: x.keys[0], clicks: x.clicks, imp: x.impressions, ctr: x.ctr, pos: x.position });
    const qs = (queries.rows || []).map(row);
    return {
      days, hourly: isHourly, series: (byDay.rows || []).map(row), queries: qs, pages: (pages.rows || []).map(row),
      countries: (countries.rows || []).map(row), devices: (devices.rows || []).map(row),
      // chances: seen often, rarely clicked, already on page 1-2
      chances: qs.filter((x) => x.imp >= 10 && x.pos >= 4 && x.pos <= 20 && x.ctr < 0.05).sort((a, b) => b.imp - a.imp).slice(0, 15),
    };
  } catch (e) { return { error: String(e.message || e) }; }
}


// ---------- anonymous usage statistics (no cookies, no IP, no identifiers) ----------
const PATH_OK = /^\/[A-Za-z0-9/_.\-]{0,150}$/;
const EV = { out: 1, search: 1, check: 1, ai: 1, newsletter: 1 };
export async function metric(req, env) {
  const ok = new Response(null, { status: 204 });
  const allowed = (env.ALLOWED_ORIGINS || "").split(",").map((x) => x.trim());
  if (!allowed.includes(req.headers.get("Origin") || "") || !env.METRICS) return ok;
  const raw = await req.text();
  if (raw.length > 4000) return ok;
  let b; try { b = JSON.parse(raw); } catch { return ok; }
  const p = String(b.p || ""); if (!PATH_OK.test(p)) return ok;
  const r = String(b.r || "").slice(0, 100).replace(/[^A-Za-z0-9/_.\-]/g, "");
  const dev = b.w === "mobile" ? "mobile" : "desktop";
  const lang = /^[a-z]{2}$/.test(b.l || "") ? b.l : "";
  const cc = (req.cf && req.cf.country) || "";
  const t = Math.max(0, Math.min(1800, Number(b.t) || 0)), sc = Math.max(0, Math.min(100, Number(b.s) || 0)), first = b.f ? 1 : 0;
  // blobs: kind, path, name, value, previous page/site, device, country, language
  // doubles: views, active seconds, scroll %, read to the end
  env.METRICS.writeDataPoint({ indexes: [first ? "view" : "more"], blobs: [first ? "view" : "more", p, "", "", first ? r : "", dev, cc, lang], doubles: [first, t, first ? sc : 0, first && sc >= 90 ? 1 : 0] });
  for (const e of (Array.isArray(b.e) ? b.e : []).slice(0, 10)) {
    if (!Array.isArray(e) || !EV[e[0]]) continue;
    const v = String(e[1] || "").toLowerCase().replace(/[\u0000-\u001f<>"]/g, "").slice(0, 60);
    env.METRICS.writeDataPoint({ indexes: ["ev"], blobs: ["ev", p, e[0], v, "", dev, cc, lang], doubles: [0, 0, 0, 0] });
  }
  return ok;
}

// Content Security Policy violation reports from the browser (report-uri). Stored like the usage statistics:
// page path, violated rule, blocked host – no IP, no identifiers.
export async function cspReport(req, env) {
  const ok = new Response(null, { status: 204 });
  if (!env.METRICS) return ok;
  const raw = await req.text();
  if (raw.length > 8000) return ok;
  let r; try { r = JSON.parse(raw); } catch { return ok; }
  const list = Array.isArray(r) ? r.map((x) => x && x.body).filter(Boolean) : [r["csp-report"] || r];
  for (const c of list.slice(0, 5)) {
    const doc = String(c["document-uri"] || c.documentURL || "");
    let path = ""; try { const u = new URL(doc); if (!/(^|\.)cyber-warning\.ch$/.test(u.hostname)) continue; path = u.pathname.slice(0, 150); } catch { continue; }
    const dir = String(c["effective-directive"] || c.effectiveDirective || c["violated-directive"] || "").split(" ")[0].slice(0, 40);
    let blocked = String(c["blocked-uri"] || c.blockedURL || "");
    try { if (/^https?:/.test(blocked)) blocked = new URL(blocked).host; } catch { /* keep keyword like inline/eval */ }
    blocked = blocked.slice(0, 80).replace(/[^A-Za-z0-9.:\-_*]/g, "");
    env.METRICS.writeDataPoint({ indexes: ["csp"], blobs: ["csp", path, dir, blocked, "", "", (req.cf && req.cf.country) || "", ""], doubles: [0, 0, 0, 0] });
  }
  return ok;
}

async function aeSql(env, sql) {
  const r = await fetch(`https://api.cloudflare.com/client/v4/accounts/${env.CF_ACCOUNT_ID}/analytics_engine/sql`, {
    method: "POST", headers: { Authorization: "Bearer " + env.CF_ANALYTICS_TOKEN }, body: sql + " FORMAT JSON",
  });
  const txt = await r.text();
  if (!r.ok) throw new Error("Analytics Engine: " + txt.slice(0, 200));
  return JSON.parse(txt).data || [];
}
async function behaviour(env, p) {
  if (!env.CF_ANALYTICS_TOKEN || !env.CF_ACCOUNT_ID) return { off: true };
  const days = RANGES[p.range];
  const T = "cyber_warning_metrics";
  const where = [`timestamp > NOW() - INTERVAL '${days}' DAY`];
  const safe = (x) => String(x).replace(/[^A-Za-z0-9/_.\-]/g, "");
  if (p.path) where.push(`blob2 LIKE '%${safe(p.path)}%'`);
  if (p.country) where.push(`blob7 = '${safe(p.country)}'`);
  if (p.device) where.push(`blob6 = '${safe(p.device)}'`);
  const W = where.join(" AND ");
  const si = "_sample_interval";
  // each query on its own: one failing query must not blank the whole tab
  const errs = [];
  const q = (sql, name) => aeSql(env, sql).catch((e) => { errs.push(name + ": " + String(e.message || e).slice(0, 160)); return []; });
  try {
    const [pages, series, flows, events, entries, recent, recentEv, hours, csp] = await Promise.all([
      q(`SELECT blob2 AS k, SUM(${si} * double1) AS views, SUM(${si} * double2) AS secs, SUM(${si} * double3) AS scroll, SUM(${si} * double4) AS ends FROM ${T} WHERE ${W} AND blob1 IN ('view','more') GROUP BY k ORDER BY views DESC LIMIT 100`, "Seiten"),
      q(`SELECT ${days === 1 ? "toStartOfHour" : "toStartOfDay"}(timestamp) AS d, SUM(${si} * double1) AS views, SUM(${si} * double2) AS secs FROM ${T} WHERE ${W} AND blob1 IN ('view','more') GROUP BY d ORDER BY d`, "Verlauf"),
      q(`SELECT blob5 AS f, blob2 AS k, SUM(${si}) AS n FROM ${T} WHERE ${W} AND blob1 = 'view' AND blob5 LIKE '/%' GROUP BY f, k ORDER BY n DESC LIMIT 40`, "Wege"),
      q(`SELECT blob3 AS ev, blob4 AS v, SUM(${si}) AS n FROM ${T} WHERE ${W} AND blob1 = 'ev' GROUP BY ev, v ORDER BY n DESC LIMIT 300`, "Aktionen"),
      q(`SELECT blob2 AS k, SUM(${si}) AS n FROM ${T} WHERE ${W} AND blob1 = 'view' AND NOT (blob5 LIKE '/%') GROUP BY k ORDER BY n DESC LIMIT 30`, "Einstieg"),
      q(`SELECT timestamp AS ts, blob2 AS k, double2 AS t, double3 AS sc, blob6 AS dev, blob7 AS cc, blob5 AS f, blob8 AS lang FROM ${T} WHERE ${W} AND blob1 = 'view' ORDER BY ts DESC LIMIT 300`, "Einzelne Aufrufe"),
      q(`SELECT timestamp AS ts, blob2 AS k, blob3 AS ev, blob4 AS v, blob6 AS dev, blob7 AS cc FROM ${T} WHERE ${W} AND blob1 = 'ev' ORDER BY ts DESC LIMIT 200`, "Einzelne Aktionen"),
      q(`SELECT toStartOfHour(timestamp) AS h, SUM(${si} * double1) AS views FROM ${T} WHERE ${W} AND blob1 = 'view' GROUP BY h ORDER BY h`, "Tageszeit"),
      q(`SELECT blob3 AS dir, blob4 AS blocked, blob2 AS page, SUM(${si}) AS n FROM ${T} WHERE timestamp > NOW() - INTERVAL '${days}' DAY AND blob1 = 'csp' GROUP BY dir, blocked, page ORDER BY n DESC LIMIT 50`, "CSP"),
    ]);
    const num = (x) => Number(x) || 0;
    const pg = pages.map((x) => ({ k: x.k, views: num(x.views), avg: num(x.views) ? num(x.secs) / num(x.views) : 0, scroll: num(x.views) ? num(x.scroll) / num(x.views) : 0, ends: num(x.views) ? num(x.ends) / num(x.views) : 0 })).filter((x) => x.views > 0);
    const ev = (name) => events.filter((x) => x.ev === name).map((x) => ({ k: x.v, n: num(x.n) }));
    const search = ev("search");
    let known = []; try { known = (await siteData()).items; } catch { /* ignore */ }
    return {
      hourly: days === 1,
      series: series.map((x) => ({ d: String(x.d).replace(" ", "T"), views: num(x.views), avg: num(x.views) ? num(x.secs) / num(x.views) : 0 })),
      pages: pg, flows: flows.map((x) => ({ k: x.f + " → " + x.k, n: num(x.n) })), entries: entries.map((x) => ({ k: x.k, n: num(x.n) })),
      checks: ev("check"), ai: ev("ai"), out: ev("out"), newsletter: ev("newsletter").reduce((s, x) => s + x.n, 0),
      searchFound: search.filter((x) => x.k === "found").reduce((s, x) => s + x.n, 0),
      missing: search.filter((x) => x.k.startsWith("missing:")).map((x) => ({ k: x.k.slice(8), n: x.n, now: matchCase(known, x.k.slice(8)) })),
      recent: recent.map((x) => ({ ts: String(x.ts).replace(" ", "T") + "Z", k: x.k, t: num(x.t), sc: num(x.sc), dev: x.dev, cc: x.cc, f: x.f, lang: x.lang })),
      recentEv: recentEv.map((x) => ({ ts: String(x.ts).replace(" ", "T") + "Z", k: x.k, ev: x.ev, v: x.v, dev: x.dev, cc: x.cc })),
      hours: hours.map((x) => ({ h: String(x.h).replace(" ", "T") + "Z", n: num(x.views) })),
      csp: csp.map((x) => ({ k: x.dir + " ← " + (x.blocked || "?"), n: num(x.n), page: x.page })),
      errs,
    };
  } catch (e) { return { error: String(e.message || e) }; }
}

// ---------- public site data (cached briefly in memory) ----------
let siteCache = { at: 0 };
export const _clearSiteCache = () => { siteCache = { at: 0 }; };
async function siteData() {
  if (siteCache.items && Date.now() - siteCache.at < 300e3) return siteCache;
  const [inc, meta] = await Promise.all([
    fetch("https://cyber-warning.ch/data/incidents.de.json").then((r) => r.json()),
    fetch("https://cyber-warning.ch/data/meta.json").then((r) => r.json()).catch(() => ({})),
  ]);
  siteCache = { at: Date.now(), items: Array.isArray(inc) ? inc : inc.items || [], updated: meta.updated };
  return siteCache;
}
const cc1 = (x) => (Array.isArray(x.country) ? x.country[0] : x.country) || "";
const nsrc = (x) => (x.n_src != null ? x.n_src : (x.sources || []).length);

export function matchCase(items, term) {
  const t = String(term || "").toLowerCase().trim();
  if (t.length < 3) return "";
  const x = items.find((i) => String(i.org || "").toLowerCase().includes(t) || String(i.title || "").toLowerCase().includes(t));
  return x ? x.id : "";
}

// ---------- quality lists ----------
const DACH = ["CH", "DE", "AT", "LI"];
export function quality(items, today = iso(new Date())) {
  const t0 = Date.parse(today);
  const age = (d) => (t0 - Date.parse(d || today)) / 864e5;
  const row = (x) => ({ k: x.id, t: x.title || "", d: x.date || "", s: x.status || "", c: cc1(x), src: nsrc(x), chk: x.checked || "", len: String(x.summary || "").length });
  const pick = (f) => items.filter(f).sort((a, b) => (a.date < b.date ? 1 : -1)).slice(0, 300).map(row);
  return {
    single: pick((x) => nsrc(x) < 2),
    stale: pick((x) => (x.status === "unverified" && age(x.date) > 7) || (["claimed", "reported"].includes(x.status) && age(x.date) > 30)),
    noPlace: pick((x) => DACH.includes(cc1(x)) && !(x.place && x.place.lat)),
    unchecked: pick((x) => age(x.date) > 30 && age(x.date) <= 365 && (!x.checked || age(x.checked) > 60)),
    thin: pick((x) => String(x.summary || "").length < 300),
  };
}

// ---------- scam-checker feedback (aggregates only, no message text exists) ----------
export async function feedbackAgg(env, days = 30) {
  const since = new Date(Date.now() - days * 864e5).toISOString().slice(0, 10);
  const agg = { total: 0, by_level: {}, by_rule: {}, by_day: {}, missed: 0, false_alarms: 0 };
  let cursor;
  do {
    const l = await env.STORE.list({ prefix: "fb:", cursor, limit: 1000 });
    for (const k of l.keys) {
      const day = k.name.slice(3, 13);
      if (day < since) continue;
      const v = await env.STORE.get(k.name, "json");
      if (!v) continue;
      agg.total++;
      const L = (agg.by_level[v.l] ||= { scam: 0, legit: 0 }); L[v.a]++;
      const D = (agg.by_day[day] ||= { scam: 0, legit: 0 }); D[v.a]++;
      if (v.a === "scam" && (v.l === "none" || v.l === "low")) agg.missed++;
      if (v.a === "legit" && (v.l === "high" || v.l === "mid")) agg.false_alarms++;
      for (const r of v.k || []) { const R = (agg.by_rule[r] ||= { scam: 0, legit: 0 }); R[v.a]++; }
    }
    cursor = l.list_complete ? null : l.cursor;
  } while (cursor && agg.total < 5000);
  return agg;
}

// ---------- GitHub (private repository: needs the secret GITHUB_TOKEN) ----------
const repo = (env) => (env.GH_REPO || "fatihyapici06-max/threat-radar").trim();
const ghHead = (env, raw) => ({ Authorization: "Bearer " + env.GITHUB_TOKEN, Accept: raw ? "application/vnd.github.raw+json" : "application/vnd.github+json", "User-Agent": "cyber-warning-admin", "X-GitHub-Api-Version": "2022-11-28" });
async function ghRaw(env, path) {
  const r = await fetch(`https://api.github.com/repos/${repo(env)}/contents/${path}?ref=main`, { headers: ghHead(env, true) });
  if (!r.ok) throw new Error("GitHub " + r.status + " (" + path + ")");
  return r.text();
}
const utf8b64 = (s) => { const b = enc.encode(s); let o = ""; for (let i = 0; i < b.length; i += 0x8000) o += String.fromCharCode(...b.subarray(i, i + 0x8000)); return btoa(o); };
const b64utf8 = (s) => new TextDecoder().decode(Uint8Array.from(atob(String(s).replace(/\s+/g, "")), (c) => c.charCodeAt(0)));
async function ghEdit(env, path, change, message) {
  for (let attempt = 0; attempt < 2; attempt++) {
    const g = await fetch(`https://api.github.com/repos/${repo(env)}/contents/${path}?ref=main`, { headers: ghHead(env) });
    if (!g.ok) throw new Error("GitHub " + g.status + " beim Lesen von " + path);
    const j = await g.json();
    const next = change(b64utf8(j.content));
    if (next == null) return { unchanged: true };
    const p = await fetch(`https://api.github.com/repos/${repo(env)}/contents/${path}`, {
      method: "PUT", headers: { ...ghHead(env), "Content-Type": "application/json" },
      body: JSON.stringify({ message, content: utf8b64(next), sha: j.sha, branch: "main" }),
    });
    if (p.ok) return { ok: true };
    if (p.status !== 409 && p.status !== 422) throw new Error("GitHub " + p.status + " beim Speichern (Token braucht Schreibrecht «Contents»)");
  }
  throw new Error("GitHub: Datei wurde gleichzeitig geändert – bitte nochmals versuchen");
}

async function agent(env) {
  if (!env.GITHUB_TOKEN) return { off: true };
  const [rl, lr, cs, co] = await Promise.allSettled([ghRaw(env, "content/run_log.json"), ghRaw(env, "content/link_report.json"), ghRaw(env, "content/checker_suggestions.md"), ghRaw(env, "content/corrections.md")]);
  if (rl.status === "rejected") return { error: String(rl.reason && rl.reason.message || rl.reason) };
  const runs = (JSON.parse(rl.value).runs || []).slice().reverse();
  const n = (v) => (Array.isArray(v) ? v.length : Number(v) || 0);
  const wk = new Date(Date.now() - 7 * 864e5).toISOString().slice(0, 16);
  const seen = new Set(), problems = [];
  for (const r of runs) {
    if ((r.at || "") < wk) break;
    for (const p of r.problems || []) { const t = String(p); if (!seen.has(t)) { seen.add(t); problems.push({ at: r.at, t }); } }
  }
  const perDay = {};
  for (const r of runs) { const d = String(r.at || "").slice(0, 10); const o = (perDay[d] ||= { d, runs: 0, new: 0, upd: 0, miss: 0 }); o.runs++; o.new += n(r.new); o.upd += n(r.updated); o.miss += (r.coverage && Number(r.coverage.missing_found)) || 0; }
  let links = null; try { links = lr.status === "fulfilled" ? JSON.parse(lr.value) : null; } catch { /* ignore */ }
  const sugg = cs.status === "fulfilled" ? cs.value.split("\n").map((l, i) => ({ i, l })).filter((x) => /^- \[[ xX]\]/.test(x.l)).map((x) => ({ i: x.i, done: !/^- \[ \]/.test(x.l), t: x.l.replace(/^- \[[ xX]\]\s*/, "") })) : null;
  const corr = co.status === "fulfilled" ? co.value : null;
  return {
    runs: runs.slice(0, 80).map((r) => ({ at: r.at, by: r.by || "", s: Number(r.searches) || 0, nw: n(r.new), up: n(r.updated), bf: n(r.backfilled), sc: n(r.scam_alerts), pr: n(r.problems), cov: r.coverage ? r.coverage.missing_found : null, ids: [].concat(r.new || []).join(", ") })),
    perDay: Object.values(perDay).sort((a, b) => (a.d < b.d ? -1 : 1)).slice(-30),
    problems, links, sugg, corr,
    last: runs[0] ? runs[0].at : null,
  };
}

// ---------- per-incident performance (Google + own measurement) ----------
const caseId = (path) => { const m = /\/incident\/([a-z0-9-]+)\.html/.exec(String(path)); return m ? m[1] : null; };
export function joinCases(items, gRows, bRows) {
  const by = {};
  for (const x of items) by[x.id] = { k: x.id, t: x.title || "", d: x.date || "", s: x.status || "", c: cc1(x), gc: 0, gi: 0, gp: 0, v: 0, secs: 0 };
  for (const r of gRows || []) { const o = by[caseId(r.k)]; if (!o) continue; o.gc += r.clicks || 0; o.gi += r.imp || 0; o.gp += (r.pos || 0) * (r.imp || 0); }
  for (const r of bRows || []) { const o = by[caseId(r.k)]; if (!o) continue; o.v += Number(r.views) || 0; o.secs += Number(r.secs) || 0; }
  const rows = Object.values(by).map((o) => ({ ...o, pos: o.gi ? o.gp / o.gi : 0, avg: o.v ? o.secs / o.v : 0 }));
  const old = (d) => d && d < daysAgo(14);
  return {
    rows: rows.filter((o) => o.gi || o.v).sort((a, b) => b.gc + b.v - (a.gc + a.v)).slice(0, 400),
    silent: rows.filter((o) => !o.gi && !o.v && old(o.d)).sort((a, b) => (a.d < b.d ? 1 : -1)).slice(0, 200),
    total: rows.length,
  };
}
async function cases(env, p) {
  const days = RANGES[p.range];
  const { items } = await siteData();
  let g = null, b = null, gErr = null, bErr = null;
  if (env.GSC_SA_JSON) {
    try {
      const tok = await googleToken(env);
      const site = encodeURIComponent(env.GSC_SITE || "sc-domain:cyber-warning.ch");
      const j = await fetch(`https://www.googleapis.com/webmasters/v3/sites/${site}/searchAnalytics/query`, {
        method: "POST", headers: { Authorization: "Bearer " + tok, "Content-Type": "application/json" },
        body: JSON.stringify({ startDate: daysAgo(Math.max(7, days) + 2), endDate: daysAgo(0), dimensions: ["page"], rowLimit: 2000, dataState: "all", dimensionFilterGroups: [{ filters: [{ dimension: "page", operator: "contains", expression: "/incident/" }] }] }),
      }).then((r) => r.json());
      if (j.error) gErr = j.error.message; else g = (j.rows || []).map((x) => ({ k: x.keys[0], clicks: x.clicks, imp: x.impressions, pos: x.position }));
    } catch (e) { gErr = String(e.message || e); }
  }
  if (env.CF_ANALYTICS_TOKEN && env.CF_ACCOUNT_ID) {
    try {
      const si = "_sample_interval";
      b = await aeSql(env, `SELECT blob2 AS k, SUM(${si} * double1) AS views, SUM(${si} * double2) AS secs FROM cyber_warning_metrics WHERE timestamp > NOW() - INTERVAL '${days}' DAY AND blob1 IN ('view','more') AND blob2 LIKE '%/incident/%' GROUP BY k ORDER BY views DESC LIMIT 2000`);
    } catch (e) { bErr = String(e.message || e); }
  }
  return { ...joinCases(items, g, b), google: !!g, own: !!b, gErr, bErr };
}

// ---------- Bing (optional) ----------
async function bing(env) {
  if (!env.BING_API_KEY) return { off: true };
  const u = (m) => `https://ssl.bing.com/webmaster/api.svc/json/${m}?siteUrl=${encodeURIComponent("https://cyber-warning.ch/")}&apikey=${encodeURIComponent(env.BING_API_KEY)}`;
  const day = (x) => new Date(parseInt(String(x).replace(/\D/g, ""), 10)).toISOString().slice(0, 10);
  const agg = (list, key) => { const o = {}; for (const x of list || []) { const k = x[key] || "?"; const r = (o[k] ||= { k, clicks: 0, imp: 0, pos: 0 }); r.clicks += x.Clicks || 0; r.imp += x.Impressions || 0; r.pos += (x.AvgImpressionPosition || 0) * (x.Impressions || 0); } return Object.values(o).map((r) => ({ ...r, pos: r.imp ? r.pos / r.imp : 0 })).sort((a, b) => b.imp - a.imp).slice(0, 100); };
  try {
    const [t, q, pg] = await Promise.all([fetch(u("GetRankAndTrafficStats")).then((r) => r.json()), fetch(u("GetQueryStats")).then((r) => r.json()).catch(() => ({})), fetch(u("GetPageStats")).then((r) => r.json()).catch(() => ({}))]);
    if (!t.d) return { error: t.Message || t.ErrorCode || "Bing antwortet nicht" };
    return { series: t.d.map((x) => ({ d: day(x.Date), clicks: x.Clicks, imp: x.Impressions })).sort((a, b) => (a.d < b.d ? -1 : 1)).slice(-90), queries: agg(q.d, "Query"), pages: agg(pg.d, "Query") };
  } catch (e) { return { error: String(e.message || e) }; }
}

// ---------- own numbers ----------
async function own(env) {
  const cost = parseFloat(env.AI_COST_PER_CHECK || "0.001");
  const ai = [];
  for (let i = 29; i >= 0; i--) { const d = daysAgo(i); const n = parseInt((await env.STORE.get(`free:${d}:all`)) || "0", 10); ai.push({ d, n, usd: n * cost }); }
  let site = {}, q = null;
  try {
    const { items, updated } = await siteData();
    const wk = daysAgo(7), mo = daysAgo(30);
    const by = (f) => { const o = {}; for (const x of items) { const k = f(x) || "?"; o[k] = (o[k] || 0) + 1; } return Object.entries(o).sort((a, b) => b[1] - a[1]).map(([k, n]) => ({ k, n })); };
    site = {
      updated, total: items.length,
      ch: items.filter((x) => JSON.stringify(x.country || "").includes("CH")).length,
      last7: items.filter((x) => (x.date || "") >= wk).length, last30: items.filter((x) => (x.date || "") >= mo).length,
      thin: items.filter((x) => String(x.summary || "").length < 300 || nsrc(x) < 2).length,
      byCountry: by(cc1).slice(0, 10),
      byType: by((x) => x.type).slice(0, 10), byMonth: by((x) => String(x.date || "").slice(0, 7)).sort((a, b) => (a.k < b.k ? -1 : 1)),
    };
    q = quality(items);
  } catch { /* ignore */ }
  let fb = null;
  try { const l = await env.STORE.list({ prefix: "fb:", limit: 1000 }); fb = l.keys.length; } catch { /* ignore */ }
  return { ai, site, feedback: fb, quality: q, cap: parseInt(env.FREE_DAILY_CAP || "1000", 10), perDay: parseInt(env.FREE_PER_DAY || "5", 10), cost, mail: !!(env.RESEND_API_KEY && env.MAIL_FROM), gh: !!env.GITHUB_TOKEN };
}

// ---------- weekly e-mail report ----------
const hx = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const nf = (n) => (n == null ? "–" : Number(n).toLocaleString("de-CH", { maximumFractionDigits: 1 }));
export async function weeklyReport(env) {
  const p = params(new URLSearchParams("range=7"));
  const [cf, g, o, fb, ag] = await Promise.all([
    cloudflare(env, p).catch((e) => ({ error: String(e) })), google(env, p).catch((e) => ({ error: String(e) })), own(env),
    feedbackAgg(env, 7).catch(() => null), agent(env).catch((e) => ({ error: String(e) })),
  ]);
  const sum = (a, k) => (a || []).reduce((s, r) => s + (r[k] || 0), 0);
  const { items } = await siteData().catch(() => ({ items: [] }));
  const fresh = items.filter((x) => (x.date || "") >= daysAgo(7)).sort((a, b) => (a.date < b.date ? 1 : -1));
  const ai7 = o.ai.slice(-7);
  const sec = [];
  const li = (rows) => "<ul>" + rows.join("") + "</ul>";
  sec.push(["Besucher (7 Tage)", cf.off ? "<p>Cloudflare nicht verbunden.</p>" : cf.error ? "<p>Fehler: " + hx(cf.error) + "</p>" :
    li([`<li>${nf(sum(cf.series, "v"))} Besuche, ${nf(sum(cf.series, "n"))} Seitenaufrufe</li>`].concat((cf.pages || []).slice(0, 5).map((r) => `<li>${hx(r.k)}: ${nf(r.n)}</li>`)))]);
  sec.push(["Google-Suche (7 Tage)", g.off ? "<p>Search Console nicht verbunden.</p>" : g.error ? "<p>Fehler: " + hx(g.error) + "</p>" :
    li([`<li>${nf(sum(g.series, "clicks"))} Klicks, ${nf(sum(g.series, "imp"))} Impressionen</li>`].concat((g.queries || []).slice(0, 5).map((r) => `<li>«${hx(r.k)}»: ${nf(r.clicks)} Klicks, Pos. ${nf(r.pos)}</li>`))) +
    ((g.chances || []).length ? "<p>Chancen (oft gesehen, selten geklickt): " + g.chances.slice(0, 3).map((r) => "«" + hx(r.k) + "»").join(", ") + "</p>" : "")]);
  sec.push([`Neue Fälle, gemeldet in den letzten 7 Tagen (${fresh.length})`, fresh.length ? li(fresh.slice(0, 15).map((x) => `<li><a href="https://cyber-warning.ch/incident/${hx(x.id)}.html">${hx(x.title)}</a> (${hx(cc1(x))})</li>`)) : "<p>Keine.</p>"]);
  sec.push(["KI-Prüfung", `<p>${nf(sum(ai7, "n"))} Prüfungen in 7 Tagen, geschätzt USD ${nf(sum(ai7, "usd"))}. Höchster Tag: ${nf(Math.max(0, ...ai7.map((r) => r.n)))} von ${nf(o.cap)}.</p>`]);
  if (fb) sec.push(["Scam-Checker-Rückmeldungen (7 Tage)", `<p>${nf(fb.total)} Rückmeldungen, davon ${nf(fb.missed)} übersehene Betrugsnachrichten und ${nf(fb.false_alarms)} Fehlalarme.</p>`]);
  if (o.quality) sec.push(["Offene Qualitätspunkte", li([["nur eine Quelle", o.quality.single], ["ungeprüfte/alte Behauptungen", o.quality.stale], ["ohne Kartenort", o.quality.noPlace], ["Nachkontrolle fällig", o.quality.unchecked]].map(([l, a]) => `<li>${l}: ${a.length}</li>`))]);
  if (ag && !ag.off) sec.push(["Hinweise des Agenten (7 Tage)", ag.error ? "<p>Fehler: " + hx(ag.error) + "</p>" : ag.problems.length ? li(ag.problems.slice(0, 25).map((x) => `<li>${hx(x.t)}</li>`)) : "<p>Keine.</p>"]);
  const html = `<div style="font:14px/1.5 system-ui,sans-serif;max-width:680px"><h1 style="font-size:18px">Cyber Warning – Wochenbericht</h1>` + sec.map(([h, b]) => `<h2 style="font-size:15px;margin:18px 0 4px">${hx(h)}</h2>${b}`).join("") + `<p style="color:#6b7280;font-size:12px">Alle Details: <a href="https://ai.cyber-warning.ch/admin">ai.cyber-warning.ch/admin</a></p></div>`;
  const text = sec.map(([h, b]) => h + "\n" + b.replace(/<li>/g, "- ").replace(/<[^>]+>/g, "").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"')).join("\n\n");
  return { subject: `Cyber Warning – Wochenbericht ${iso(new Date())}`, html, text };
}
export async function sendWeekly(env, force) {
  const to = (env.REPORT_TO || env.ADMIN_EMAILS || "").split(",").map((s) => s.trim()).filter(Boolean);
  if (!env.RESEND_API_KEY || !env.MAIL_FROM || !to.length) return { off: true };
  const key = "weekly:" + iso(new Date());
  if (!force && (await env.STORE.get(key))) return { skipped: true };
  const m = await weeklyReport(env);
  const r = await fetch("https://api.resend.com/emails", {
    method: "POST", headers: { Authorization: "Bearer " + env.RESEND_API_KEY, "Content-Type": "application/json" },
    body: JSON.stringify({ from: env.MAIL_FROM, to, subject: m.subject, html: m.html, text: m.text }),
  });
  if (!r.ok) throw new Error("Resend " + r.status + " " + (await r.text()).slice(0, 200));
  await env.STORE.put(key, "1", { expirationTtl: 8 * 86400 });
  return { ok: true, to: to.length };
}

// ---------- actions from the admin page (write to GitHub) ----------
const clean = (s, n) => String(s || "").replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, "").trim().slice(0, n);
export async function adminAction(req, env, who) {
  const b = await req.json().catch(() => ({}));
  if (b.kind === "weekly") {
    try { return { ok: true, result: await sendWeekly(env, true) }; } catch (e) { return { error: String(e.message || e) }; }
  }
  if (!env.GITHUB_TOKEN) return { error: "GitHub ist nicht verbunden (Secret GITHUB_TOKEN fehlt)." };
  const today = iso(new Date());
  try {
    if (b.kind === "correction") {
      const id = clean(b.id, 80).toLowerCase();
      if (id && !/^[a-z0-9-]{3,80}$/.test(id)) return { error: "Ungültige Fall-ID." };
      const text = clean(b.text, 1500);
      if (text.length < 5) return { error: "Bitte beschreiben, was falsch ist." };
      const r = await ghEdit(env, "content/corrections.md", (cur) => cur.replace(/\s*$/, "\n") + `\n## ${today} – ${id || "allgemein"}\n${text.replace(/\r/g, "")}\n(Eingereicht über die Adminseite von ${who})\n`, `admin: correction request${id ? " for " + id : ""}`);
      return { ok: true, ...r };
    }
    if (b.kind === "suggestion") {
      const line = Number(b.line), done = !!b.done, t = clean(b.t, 4000);
      const r = await ghEdit(env, "content/checker_suggestions.md", (cur) => {
        const L = cur.split("\n");
        if (!(line >= 0 && line < L.length) || !/^- \[[ xX]\]/.test(L[line]) || L[line].replace(/^- \[[ xX]\]\s*/, "") !== t) throw new Error("Die Liste hat sich geändert – bitte neu laden.");
        const n = L[line].replace(/^- \[[ xX]\]/, done ? "- [x]" : "- [ ]");
        if (n === L[line]) return null;
        L[line] = n; return L.join("\n");
      }, `admin: checker suggestion ${done ? "done" : "reopened"}`);
      return { ok: true, ...r };
    }
  } catch (e) { return { error: String(e.message || e) }; }
  return { error: "Unbekannte Aktion." };
}

export async function adminData(env, ctx, sp) {
  const p = params(sp);
  const src = ["cf", "google", "own", "bing", "beh", "cases", "fb", "agent", "weekly"].includes(sp.get("src")) ? sp.get("src") : "cf";
  const k = "admin:v2:" + src + ":" + JSON.stringify(p);
  if (!sp.has("fresh")) { const c = await env.STORE.get(k, "json"); if (c) return c; }
  const run = { beh: () => behaviour(env, p), cf: () => cloudflare(env, p), google: () => google(env, p), bing: () => bing(env), cases: () => cases(env, p), fb: async () => ({ ...(await feedbackAgg(env, RANGES[p.range])), gh: !!env.GITHUB_TOKEN }), agent: () => agent(env), weekly: () => weeklyReport(env), own: () => own(env) };
  let data;
  try { data = await run[src](); } catch (e) { data = { error: String((e && e.message) || e) }; }
  const out = { at: new Date().toISOString(), src, p, data };
  if (!data.error) ctx.waitUntil(env.STORE.put(k, JSON.stringify(out), { expirationTtl: 900 }));
  return out;
}

export const ADMIN_HTML = `<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow">
<title>Cyber Warning – Statistik</title><style>
:root{--b:#e5e7eb;--t:#111827;--m:#6b7280;--r:#dc2626;--a:#2563eb;--bg:#f6f7f9}*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,sans-serif;color:var(--t);background:var(--bg)}
header{position:sticky;top:0;z-index:5;background:#fff;border-bottom:1px solid var(--b);padding:10px 16px;display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between}
h1{font-size:17px;margin:0}nav button{font:inherit;border:0;background:none;padding:7px 12px;border-radius:8px;cursor:pointer;color:var(--m)}nav button.on{background:#eef2ff;color:var(--a);font-weight:600}
main{max-width:1200px;margin:0 auto;padding:14px;display:grid;gap:14px}.card{background:#fff;border:1px solid var(--b);border-radius:12px;padding:14px;min-width:0}
.bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center}.bar label{font-size:12px;color:var(--m);display:flex;flex-direction:column;gap:2px}
select,input{font:inherit;padding:6px 8px;border:1px solid var(--b);border-radius:8px;background:#fff;min-width:110px}button.s{font:inherit;padding:6px 12px;border:1px solid var(--b);border-radius:8px;background:#fff;cursor:pointer}button.p{background:var(--a);color:#fff;border-color:var(--a)}
.chips{display:flex;gap:6px;flex-wrap:wrap}.chip{background:#eef2ff;color:var(--a);border-radius:99px;padding:3px 10px;font-size:12px;cursor:pointer}.chip:after{content:" ×"}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}.k b{display:block;font-size:24px}.k span{color:var(--m);font-size:12px}
h2{font-size:15px;margin:0 0 8px;display:flex;justify-content:space-between;align-items:center;gap:8px}h2 a{font-size:12px;font-weight:400;color:var(--a);cursor:pointer}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:14px}table{width:100%;border-collapse:collapse;font-size:13px}td,th{padding:5px 4px;border-bottom:1px solid #f1f1f1;text-align:left;vertical-align:top}th{color:var(--m);font-weight:500;cursor:pointer;white-space:nowrap}
td.n,th.n{text-align:right;white-space:nowrap}tr.c{cursor:pointer}tr.c:hover{background:#f8fafc}.w{word-break:break-all}.meter{height:4px;background:#e0e7ff;border-radius:2px;margin-top:3px}.meter i{display:block;height:4px;background:var(--a);border-radius:2px}
.note{color:var(--m);font-size:12px}.k.warn{border-color:#fca5a5;background:#fef2f2}textarea{font:inherit;width:100%;padding:8px;border:1px solid var(--b);border-radius:8px;margin:6px 0}.sl{padding-left:18px;margin:6px 0}.sl li{margin:6px 0}.sl li.done span{color:var(--m);text-decoration:line-through}.pre{white-space:pre-wrap;font-size:12px;max-height:380px;overflow:auto;background:#f8fafc;padding:8px;border-radius:8px}.mailprev{border:1px dashed var(--b);border-radius:8px;padding:10px;margin-top:10px}.err{color:var(--r)}svg text{font-size:10px;fill:#6b7280}.tbl{max-height:420px;overflow:auto}
</style></head><body>
<header><h1>Cyber Warning · Admin</h1><nav id="tabs"><button data-t="cf" class="on">Besucher</button><button data-t="beh">Verhalten</button><button data-t="google">Google-Suche</button><button data-t="bing">Bing</button><button data-t="cases">Fälle</button><button data-t="qual">Qualität</button><button data-t="fb">Scam-Checker</button><button data-t="agent">Agent</button><button data-t="own">Inhalte &amp; KI</button></nav><span class="note" id="at"></span></header>
<main id="m"><p class="note">Lädt…</p></main>
<script>
const $=s=>document.querySelector(s),esc=s=>String(s??"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const fmt=n=>n==null?"–":Number(n).toLocaleString("de-CH",{maximumFractionDigits:1}),pct=x=>(x*100).toFixed(1)+" %";
const CN=(()=>{try{return new Intl.DisplayNames(["de"],{type:"region"})}catch{return null}})(),cname=c=>c&&c.length===2&&CN?CN.of(c)+" ("+c+")":c;
const G3={che:"CH",deu:"DE",aut:"AT",lie:"LI",usa:"US",fra:"FR",ita:"IT",gbr:"GB",nld:"NL",ind:"IN",esp:"ES",bel:"BE",pol:"PL",can:"CA"};
const g3=c=>G3[c]?cname(G3[c]):c.toUpperCase();
let tab=new URLSearchParams(location.hash.slice(1)).get("t")||"cf";
let st=Object.fromEntries(new URLSearchParams(location.hash.slice(1)));delete st.t;st.range=st.range||"30";
const save=()=>{const u=new URLSearchParams({t:tab,...st});for(const[k,v]of[...u])if(!v)u.delete(k);location.hash=u.toString()};
const LAB={country:"Land",notcountry:"ohne Länder",path:"Seite enthält",ref:"Herkunft",device:"Gerät",browser:"Browser",os:"System",q:"Suchbegriff enthält",page:"Seite enthält",gcountry:"Land",gdevice:"Gerät"};
const CF_KEYS=["country","notcountry","path","ref","device","browser","os"],G_KEYS=["q","page","gcountry","gdevice"],B_KEYS=["path","country","device"];
function chart(rows,key,lab,hourly){if(!rows.length)return'<p class="note">Keine Daten im Zeitraum.</p>';const W=1000,H=180,P=28,mx=Math.max(1,...rows.map(r=>r[key]));const bw=(W-P)/rows.length;
 let s='<svg viewBox="0 0 '+W+' '+(H+22)+'" width="100%" role="img">';for(let i=0;i<=4;i++){const y=H-(H-10)*i/4;s+='<line x1="'+P+'" x2="'+W+'" y1="'+y+'" y2="'+y+'" stroke="#f0f0f0"/><text x="0" y="'+(y+3)+'">'+fmt(mx*i/4)+'</text>'}
 rows.forEach((r,i)=>{const h=(H-10)*r[key]/mx,x=P+i*bw;s+='<rect x="'+(x+1)+'" y="'+(H-h)+'" width="'+Math.max(1,bw-2)+'" height="'+h+'" fill="#2563eb" rx="2"><title>'+esc(r.d)+': '+fmt(r[key])+' '+lab+'</title></rect>';
 if(rows.length<=31||i%Math.ceil(rows.length/15)===0)s+='<text x="'+(x+bw/2)+'" y="'+(H+14)+'" text-anchor="middle">'+esc(!/^\\d{4}-/.test(String(r.d))?r.d:hourly?String(r.d).slice(11,13)+'h':String(r.d).slice(5).split("-").reverse().join("."))+'</text>'});return s+"</svg>"}
function table(id,rows,cols,click){if(!rows||!rows.length)return'<p class="note">Keine Daten.</p>';const mx=Math.max(1,...rows.map(r=>r[cols[1][1]]||0));
 return'<div class="tbl"><table data-id="'+id+'"><tr>'+cols.map((c,i)=>'<th class="'+(i?"n":"")+'" data-i="'+i+'">'+c[0]+"</th>").join("")+"</tr>"+rows.map((r,ri)=>'<tr class="'+(click?"c":"")+'" data-r="'+ri+'">'+cols.map((c,i)=>{const x=r[c[1]],v=typeof c[2]=="function"?c[2](r):(i&&(typeof x==="number"||x==null)?fmt(x):esc(x));return'<td class="'+(i?"n":"w")+'">'+v+(i===1&&typeof r[c[1]]==="number"?'<div class="meter"><i style="width:'+(100*(r[c[1]]||0)/mx)+'%"></i></div>':"")+"</td>"}).join("")+"</tr>").join("")+"</table></div>"}
const tables={};
function csv(id){const t=tables[id];if(!t)return;const lines=[t.cols.map(c=>c[0]).join(";")].concat(t.rows.map(r=>t.cols.map(c=>String(r[c[1]]??"").replace(/;/g,",")).join(";")));const a=document.createElement("a");a.href=URL.createObjectURL(new Blob(["\\ufeff"+lines.join("\\n")],{type:"text/csv"}));a.download=id+".csv";a.click()}
function block(id,title,rows,cols,filterKey,note){tables[id]={rows,cols,filterKey};return'<div class="card"><h2>'+title+'<a data-csv="'+id+'">CSV</a></h2>'+(note?'<p class="note">'+note+"</p>":"")+table(id,rows,cols,!!filterKey)+"</div>"}
function bar(keys){const r=st.range;let h='<div class="card"><div class="bar"><label>Zeitraum<select id="f-range">'+[["1","24 Stunden"],["7","7 Tage"],["30","30 Tage"],["90","90 Tage"]].map(o=>'<option value="'+o[0]+'"'+(r===o[0]?" selected":"")+">"+o[1]+"</option>").join("")+"</select></label>";
 if(tab==="cf"||tab==="beh")h+='<label>Seite enthält<input id="f-path" value="'+esc(st.path||"")+'" placeholder="/incident"></label><label>Land (2 Buchst.)<input id="f-country" value="'+esc(st.country||"")+'" placeholder="CH" size="4"></label>'+(tab==="cf"?'<label>Länder ausblenden<input id="f-notcountry" value="'+esc(st.notcountry||"")+'" placeholder="US,IN"></label>':'')+'<label>Gerät<select id="f-device"><option value="">alle</option>'+["desktop","mobile","tablet"].map(d=>'<option'+(st.device===d?" selected":"")+">"+d+"</option>").join("")+"</select></label>";
 if(tab==="google")h+='<label>Suchbegriff enthält<input id="f-q" value="'+esc(st.q||"")+'" placeholder="phishing"></label><label>Seite enthält<input id="f-page" value="'+esc(st.page||"")+'" placeholder="/incident/"></label><label>Gerät<select id="f-gdevice"><option value="">alle</option>'+["DESKTOP","MOBILE","TABLET"].map(d=>'<option'+(st.gdevice===d?" selected":"")+">"+d+"</option>").join("")+"</select></label>";
 h+='<button class="s p" id="f-go">Anwenden</button><button class="s" id="f-clear">Filter löschen</button><button class="s" id="f-fresh" title="Zwischenspeicher umgehen">Neu laden</button></div>';
 const act=keys.filter(k=>st[k]);if(act.length)h+='<div class="chips" style="margin-top:8px">'+act.map(k=>'<span class="chip" data-k="'+k+'">'+LAB[k]+": "+esc(k==="country"?cname(st[k]):k==="gcountry"?g3(st[k]):st[k])+"</span>").join("")+"</div>";
 return h+"</div>"}
function wire(keys){const v=id=>{const e=$("#f-"+id);return e?e.value.trim():undefined};
 if($("#f-go")){$("#f-go").onclick=()=>{st.range=v("range");for(const k of keys){const x=v(k);if(x!==undefined)st[k]=k==="country"||k==="notcountry"?x.toUpperCase().replace(/\\s/g,""):x}load()};
 $("#f-range").onchange=$("#f-go").onclick;document.querySelectorAll(".bar input").forEach(i=>i.onkeydown=e=>{if(e.key==="Enter")$("#f-go").onclick()});
 $("#f-clear").onclick=()=>{for(const k of keys)delete st[k];load()};$("#f-fresh").onclick=()=>load(true);}
 document.querySelectorAll(".chip").forEach(c=>c.onclick=()=>{delete st[c.dataset.k];load()});
 document.querySelectorAll("[data-csv]").forEach(a=>a.onclick=()=>csv(a.dataset.csv));
 document.querySelectorAll("table[data-id]").forEach(t=>{const T=tables[t.dataset.id];
  t.querySelectorAll("th").forEach(th=>th.onclick=()=>{const c=T.cols[th.dataset.i][1];T.desc=T.sortc===c?!T.desc:true;T.sortc=c;T.rows.sort((a,b)=>(a[c]>b[c]?1:a[c]<b[c]?-1:0)*(T.desc?-1:1));t.outerHTML=table(t.dataset.id,T.rows,T.cols,!!T.filterKey);wire(keys)});
  if(T.filterKey)t.querySelectorAll("tr.c").forEach(tr=>tr.onclick=e=>{const r=T.rows[tr.dataset.r];if(T.filterKey==="corr"){if(e.target.tagName!=="A")corrPick(r.k);return}st[T.filterKey]=T.filterKey==="page"?r.k.replace("https://cyber-warning.ch",""):r.k;load()})})}
const sum=(a,k)=>(a||[]).reduce((s,r)=>s+(r[k]||0),0);
function renderCF(d){const x=d.data;let h=bar(CF_KEYS);if(x.off)return h+'<div class="card note">Cloudflare ist nicht verbunden.</div>';if(x.error)return h+'<div class="card err">Cloudflare: '+esc(x.error)+"</div>";
 const v=sum(x.series,"v"),n=sum(x.series,"n"),mob=(x.devices.find(r=>r.k==="mobile")||{}).n||0,dev=sum(x.devices,"n")||1,dir=(x.refs.find(r=>r.k==="(direkt)")||{}).n||0,google=x.refs.filter(r=>/google\\./.test(r.k)).reduce((s,r)=>s+r.n,0);
 h+='<div class="kpis">'+[["Besuche",fmt(v)],["Seitenaufrufe",fmt(n)],["Seiten pro Besuch",v?fmt(n/v):"–"],["Anteil Handy",pct(mob/dev)],["Über Google",fmt(google)],["Direkt / unbekannt",fmt(dir)]].map(k=>'<div class="card k"><b>'+k[1]+"</b><span>"+k[0]+"</span></div>").join("")+"</div>";
 h+='<div class="card"><h2>'+(x.hourly?"Besuche pro Stunde":"Besuche pro Tag")+"</h2>"+chart(x.series,"v","Besuche",x.hourly)+'<p class="note">Cloudflare zählt eine Stichprobe und rechnet hoch – bei kleinen Zahlen ungenau. Bots sind herausgefiltert. Klick auf eine Tabellenzeile filtert danach.</p></div>';
 const C=[["Eintrag","k"],["Aufrufe","n"],["Besuche","v"]];
 h+='<div class="grid">'+block("seiten","Seiten",x.pages,C,"path")+block("herkunft","Herkunft (verweisende Seiten)",x.refs,C,"ref","«(direkt)» = getippt, Lesezeichen, Apps oder Datenschutz-Browser")+"</div>";
 h+='<div class="grid">'+block("laender","Länder",x.countries,[["Land","k",r=>esc(cname(r.k))],["Aufrufe","n"],["Besuche","v"]],"country")+block("geraete","Geräte",x.devices,C,"device")+"</div>";
 h+='<div class="grid">'+block("browser","Browser",x.browsers,C,"browser")+block("system","Betriebssysteme",x.oses,C,"os")+"</div>";return h}
function renderG(d){const x=d.data;let h=bar(G_KEYS);if(x.off)return h+'<div class="card note">Google Search Console ist noch nicht verbunden (Secret GSC_SA_JSON fehlt).</div>';if(x.error)return h+'<div class="card err">Google: '+esc(x.error)+'</div><div class="card note">Häufigste Ursache: Das technische Konto ist in der Search Console noch nicht als Nutzer eingetragen.</div>';
 const c=sum(x.series,"clicks"),i=sum(x.series,"imp"),pos=i?x.series.reduce((s,r)=>s+r.pos*r.imp,0)/i:0;
 h+='<div class="kpis">'+[["Klicks",fmt(c)],["Impressionen",fmt(i)],["Klickrate",i?pct(c/i):"–"],["Ø Position",i?fmt(pos):"–"],["Suchbegriffe",fmt(x.queries.length)+(x.queries.length>=100?"+":"")]].map(k=>'<div class="card k"><b>'+k[1]+"</b><span>"+k[0]+" ("+(x.hourly?"24 Std.":x.days+(x.days===1?" Tag":" Tage"))+")</span></div>").join("")+"</div>";
 const p2=n=>String(n).padStart(2,"0"),sd=r=>{if(!x.hourly)return r.k;const t=new Date(r.k);return t.getFullYear()+"-"+p2(t.getMonth()+1)+"-"+p2(t.getDate())+"T"+p2(t.getHours())+":00"};
 h+='<div class="card"><h2>Impressionen und Klicks pro '+(x.hourly?"Stunde":"Tag")+'</h2>'+chart(x.series.map(r=>({d:sd(r),imp:r.imp})),"imp","Impressionen",x.hourly)+chart(x.series.map(r=>({d:sd(r),clicks:r.clicks})),"clicks","Klicks",x.hourly)+'<p class="note">Oben Impressionen (wie oft die Seite in Google erschien), unten Klicks. '+(x.hourly?"Stundenwerte der letzten 24 Stunden. Die Tabellen unten zählen ganze Tage (heute und gestern), weil Google sie nur tageweise liefert.":"Google-Daten sind 2–3 Tage verzögert; die letzten Tage sind vorläufig.")+'</p></div>';
 const C=[["Eintrag","k"],["Klicks","clicks"],["Impr.","imp"],["CTR","ctr",r=>pct(r.ctr)],["Pos.","pos",r=>fmt(r.pos)]];
 if(x.chances.length)h+=block("chancen","Chancen: oft gesehen, selten geklickt",x.chances,C,"q","Position 4–20 und Klickrate unter 5 %. Hier lohnt sich ein besserer Titel oder ein eigener Ratgeber.");
 h+='<div class="grid">'+block("suchbegriffe","Suchbegriffe",x.queries,C,"q")+block("gseiten","Seiten in Google",x.pages,[["Seite","k",r=>esc(r.k.replace("https://cyber-warning.ch",""))]].concat(C.slice(1)),"page")+"</div>";
 h+='<div class="grid">'+block("glaender","Länder",x.countries,[["Land","k",r=>esc(g3(r.k))]].concat(C.slice(1)),"gcountry")+block("ggeraete","Geräte",x.devices,C,"gdevice")+"</div>";return h}

const mmss=s=>{s=Math.round(s||0);return s<60?s+" s":Math.floor(s/60)+" min "+String(s%60).padStart(2,"0")+" s"};
function renderBeh(d){const x=d.data;let h=bar(B_KEYS);if(x.off)return h+'<div class="card note">Nicht verbunden.</div>';if(x.error)return h+'<div class="card err">'+esc(x.error)+'</div>';
 if((x.errs||[]).length)h+='<div class="card err">Teile konnten nicht geladen werden: '+x.errs.map(esc).join(" · ")+'</div>';
 const v=sum(x.pages,"views"),avg=v?x.pages.reduce((s,r)=>s+r.avg*r.views,0)/v:0,ends=v?x.pages.reduce((s,r)=>s+r.ends*r.views,0)/v:0,chk=sum(x.checks,"n"),ai=sum(x.ai,"n"),miss=sum(x.missing,"n");
 h+='<div class="kpis">'+[["Seitenaufrufe (gemessen)",fmt(v)],["Ø aktive Lesezeit",mmss(avg)],["bis zum Ende gelesen",pct(ends)],["Nachrichten geprüft",fmt(chk)],["KI-Prüfungen",fmt(ai)],["Firmen-Suchen gefunden / nicht",fmt(x.searchFound)+" / "+fmt(miss)],["Newsletter-Anmeldungen",fmt(x.newsletter)]].map(k=>'<div class="card k"><b>'+k[1]+"</b><span>"+k[0]+"</span></div>").join("")+"</div>";
 h+='<div class="card"><h2>Ø aktive Lesezeit '+(x.hourly?"pro Stunde":"pro Tag")+'</h2>'+chart(x.series.map(r=>({d:x.hourly?r.d:r.d.slice(0,10),avg:Math.round(r.avg)})),"avg","Sekunden",x.hourly)+'<p class="note">Eigene Messung ohne Cookies und ohne IP-Adressen: Es zählt nur die Zeit, in der der Tab sichtbar ist. Startet am Tag der Einführung – ältere Tage sind leer.</p></div>';
 h+=block("bseiten","Seiten: Lesezeit und Scrolltiefe",x.pages,[["Seite","k"],["Aufrufe","views"],["Ø Zeit","avg",r=>mmss(r.avg)],["Ø gescrollt","scroll",r=>Math.round(r.scroll)+" %"],["bis Ende","ends",r=>pct(r.ends)]],"path","Kurze Zeit und wenig Scrollen = Leute finden nicht, was sie suchen. Klick auf eine Zeile filtert.");
 h+='<div class="grid">'+block("flows","Wege: von Seite → zu Seite",x.flows,[["Weg","k"],["Anzahl","n"]])+block("einstieg","Einstiegsseiten (von aussen)",x.entries,[["Seite","k"],["Besuche","n"]],"path")+"</div>";
 h+='<div class="grid">'+block("fehlt","Gesucht, aber nicht gefunden",x.missing,[["Suchbegriff (Firma prüfen)","k"],["Anzahl","n"],["inzwischen vorhanden","now",r=>r.now?'<a href="https://cyber-warning.ch/incident/'+esc(r.now)+'.html" target="_blank" rel="noopener">'+esc(r.now)+"</a>":'<span class="err">fehlt noch</span>']],null,"Firmen, nach denen gesucht wurde, zu denen es beim Suchen keinen Fall gab. Rechts: ob es inzwischen einen gibt. Was noch fehlt, ist ein Kandidat für den Agenten.")+block("check","Nachrichten-Check: Ergebnis",x.checks.map(r=>({k:{high:"Betrug sehr wahrscheinlich",mid:"verdächtig",low:"wenig verdächtig",none:"keine Warnzeichen"}[r.k]||r.k,n:r.n})),[["Ergebnis","k"],["Anzahl","n"]])+"</div>";
 h+='<div class="grid">'+block("kiv","KI-Prüfung: Urteil",x.ai.map(r=>({k:{scam:"Betrug",likely_scam:"wahrscheinlich Betrug",unclear:"unklar",likely_legit:"wahrscheinlich echt"}[r.k]||r.k,n:r.n})),[["Urteil","k"],["Anzahl","n"]])+block("out","Klicks auf andere Websites",x.out,[["Ziel","k"],["Klicks","n"]],null,"z. B. Meldestellen, Quellen, Have I Been Pwned")+"</div>";
 const HB=Array.from({length:24},(_,i)=>({d:String(i).padStart(2,"0")+"h",n:0})),WD=["Mo","Di","Mi","Do","Fr","Sa","So"].map(d=>({d,n:0}));(x.hours||[]).forEach(r=>{const t=new Date(r.h);HB[t.getHours()].n+=r.n;WD[(t.getDay()+6)%7].n+=r.n});
 h+='<div class="grid"><div class="card"><h2>Tageszeit (Schweizer Zeit)</h2>'+chart(HB,"n","Aufrufe")+'</div><div class="card"><h2>Wochentag</h2>'+chart(WD,"n","Aufrufe")+"</div></div>";
 const tm=s=>new Date(s).toLocaleString("de-CH",{day:"2-digit",month:"2-digit",hour:"2-digit",minute:"2-digit"});
 const EVN={check:"Nachricht geprüft",ai:"KI-Prüfung",search:"Firma gesucht",out:"Link nach aussen",newsletter:"Newsletter"};
 h+=block("einzeln","Einzelne Seitenaufrufe (neueste zuerst)",(x.recent||[]).map(r=>({...r,when:tm(r.ts)})),[["Zeit","when"],["Seite","k"],["Dauer","t",r=>mmss(r.t)],["gescrollt","sc",r=>Math.round(r.sc)+" %"],["Gerät","dev",r=>r.dev==="mobile"?"Handy":"Computer"],["Land","cc"],["kam von","f",r=>esc(r.f||"direkt")]],null,"Jede Zeile ist ein Seitenaufruf ohne Kennung – aufeinanderfolgende Aufrufe derselben Person lassen sich nicht verbinden. «kam von» zeigt die vorherige Seite auf cyber-warning.ch oder die verweisende Website. Dauer = sichtbare Zeit bis zum ersten Verlassen des Tabs.");
 h+=block("einzelev","Einzelne Aktionen (neueste zuerst)",(x.recentEv||[]).map(r=>({...r,when:tm(r.ts)})),[["Zeit","when"],["Aktion","ev",r=>esc(EVN[r.ev]||r.ev)],["Detail","v"],["Seite","k"],["Gerät","dev",r=>r.dev==="mobile"?"Handy":"Computer"],["Land","cc"]],null,"Ergebnis des Checks (nie der Text), gesuchte Firma nur wenn nicht gefunden, angeklickte Domain.");
 h+=block("csp","Sicherheitsregel (CSP): Meldungen",x.csp||[],[["Regel ← blockierte Quelle","k"],["Anzahl","n"],["z. B. Seite","page"]],null,(x.csp&&x.csp.length?"Diese Quellen würden blockiert. Echte Dienste in die Regel aufnehmen, Unbekanntes prüfen.":"Keine Meldungen – die Regel kann von «nur melden» auf «blockieren» umgestellt werden.")+" Browser-Erweiterungen der Besucher erzeugen manchmal Meldungen; die sind harmlos.");
 return h}
function renderOwn(d){const x=d.data,s=x.site||{},today=(x.ai.at(-1)||{}).n||0,peak=Math.max(0,...x.ai.map(r=>r.n)),cap=x.cap||1000;
 let h=kpis([["Vorfälle total",fmt(s.total)],["davon Schweiz",fmt(s.ch)],["neu (7 Tage)",fmt(s.last7)],["neu (30 Tage)",fmt(s.last30)],["noch dünne Fälle",fmt(s.thin)],["KI-Prüfungen heute",fmt(today)],["Tageslimit heute ausgeschöpft",pct(today/cap),today>=0.8*cap],["KI-Prüfungen 30 Tage",fmt(sum(x.ai,"n"))],["KI-Kosten 30 Tage (geschätzt)","USD "+fmt(sum(x.ai,"usd"))],["Rückmeldungen (90 T.)",fmt(x.feedback)]]);
 if(peak>=0.8*cap)h+='<div class="card err">An mindestens einem Tag wurden 80 % des Tageslimits von '+fmt(cap)+' KI-Prüfungen erreicht (Spitze: '+fmt(peak)+'). Bei Bedarf FREE_DAILY_CAP in worker/wrangler.toml erhöhen und das Monatslimit in der Anthropic-Konsole prüfen.</div>';
 h+='<div class="card"><h2>KI-Prüfungen pro Tag</h2>'+chart(x.ai,"n","Prüfungen")+'<p class="note">Limit: '+fmt(x.perDay)+' pro Person und Tag, '+fmt(cap)+' insgesamt. Kostenschätzung mit USD '+esc(String(x.cost))+' pro Prüfung (AI_COST_PER_CHECK) – die echte Rechnung steht in der Anthropic-Konsole. Agent-Daten zuletzt aktualisiert: '+(s.updated?new Date(s.updated).toLocaleString("de-CH"):"–")+"</p></div>";
 h+='<div class="card"><h2>Erfasste Vorfälle pro Monat</h2>'+chart((s.byMonth||[]).map(r=>({d:r.k+"-01",n:r.n})),"n","Vorfälle")+"</div>";
 h+='<div class="grid">'+block("vlaender","Vorfälle nach Land",(s.byCountry||[]).map(r=>({k:r.k,n:r.n})),[["Land","k",r=>esc(cname(r.k))],["Fälle","n"]])+block("vtyp","Vorfälle nach Art",s.byType||[],[["Art","k"],["Fälle","n"]])+"</div>";return h+weeklyCard(x)}
const kpis=a=>'<div class="kpis">'+a.map(k=>'<div class="card k'+(k[2]?" warn":"")+'"><b>'+k[1]+"</b><span>"+k[0]+"</span></div>").join("")+"</div>";
const caseLink=r=>'<a href="https://cyber-warning.ch/incident/'+esc(r.k)+'.html" target="_blank" rel="noopener">'+esc(r.t||r.k)+'</a><div class="note">'+esc(r.k)+"</div>";
const STAT={confirmed:"bestätigt",reported:"berichtet",claimed:"behauptet",unverified:"unbestätigt",denied:"dementiert",resolved:"behoben"};
const stat=r=>esc(STAT[r.s]||r.s);
async function act(body){const r=await fetch("/admin/action",{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json","X-Admin":"1"},body:JSON.stringify(body)});if(!r.ok)return{error:"Kein Zugriff ("+r.status+")"};return r.json()}
function corrForm(gh){return'<div class="card" id="corr"><h2>Korrektur an den Agenten melden</h2>'+(gh?"":'<p class="err">GitHub ist nicht verbunden (Secret GITHUB_TOKEN fehlt) – Senden geht erst danach.</p>')+'<p class="note">Wird unten in content/corrections.md eingetragen. Der Agent bearbeitet Korrekturen beim nächsten Lauf zuerst. Klick auf eine Fall-Zeile füllt die ID aus.</p><div class="bar"><label>Fall-ID (leer = allgemein)<input id="c-id" placeholder="roche-2026-12" size="28"></label></div><textarea id="c-text" rows="4" placeholder="Was ist falsch, was soll der Agent tun?"></textarea><div class="bar"><button class="s p" id="c-send">An den Agenten senden</button><span class="note" id="c-msg"></span></div></div>'}
function corrPick(id){const e=$("#c-id");if(!e)return;e.value=id;$("#corr").scrollIntoView({behavior:"smooth"});$("#c-text").focus()}
function wireCorr(){const b=$("#c-send");if(!b)return;b.onclick=async()=>{b.disabled=true;$("#c-msg").textContent="Sende…";const r=await act({kind:"correction",id:$("#c-id").value.trim(),text:$("#c-text").value});b.disabled=false;
 if(r.error){$("#c-msg").innerHTML='<span class="err">'+esc(r.error)+"</span>"}else{$("#c-msg").textContent="Gespeichert – der Agent sieht es beim nächsten Lauf.";$("#c-text").value=""}}}
function renderBing(d){const x=d.data;if(x.off)return'<div class="card note">Bing ist nicht verbunden. In Bing Webmaster Tools unter Einstellungen → API-Zugriff einen API-Schlüssel erzeugen und im Cloudflare-Dashboard (Workers → cyber-warning-ai → Variables and Secrets) als Secret BING_API_KEY eintragen.</div>';if(x.error)return'<div class="card err">Bing: '+esc(x.error)+"</div>";
 const c=sum(x.series,"clicks"),i=sum(x.series,"imp");let h=kpis([["Klicks",fmt(c)],["Impressionen",fmt(i)],["Klickrate",i?pct(c/i):"–"],["Tage mit Daten",fmt(x.series.length)]]);
 h+='<div class="card"><h2>Bing: Impressionen und Klicks pro Tag</h2>'+chart(x.series.map(r=>({d:r.d,imp:r.imp})),"imp","Impressionen")+chart(x.series.map(r=>({d:r.d,clicks:r.clicks})),"clicks","Klicks")+'<p class="note">Bing liefert die Daten mit einigen Tagen Verzögerung. Bing speist auch DuckDuckGo, Ecosia und Yahoo.</p></div>';
 const C=[["Eintrag","k"],["Klicks","clicks"],["Impr.","imp"],["Pos.","pos",r=>fmt(r.pos)]];
 return h+'<div class="grid">'+block("bsuch","Suchbegriffe in Bing",x.queries||[],C)+block("bseit","Seiten in Bing",(x.pages||[]).map(r=>({...r,k:String(r.k).replace("https://cyber-warning.ch","")})),C)+"</div>"}
function renderCases(d){const x=d.data;let h=bar([]);if(x.error)return h+'<div class="card err">'+esc(x.error)+"</div>";
 h+=kpis([["Fälle total",fmt(x.total)],["mit Besuchern oder Google",fmt(x.rows.length)],["ohne einen Aufruf (älter als 14 Tage)",x.google||x.own?fmt(x.silent.length):"–"],["Google-Klicks auf Fälle",fmt(sum(x.rows,"gc"))]]);
 const miss=[];if(!x.google)miss.push(x.gErr?"Google: "+esc(x.gErr):"Google Search Console nicht verbunden");if(!x.own)miss.push(x.bErr?"Eigene Messung: "+esc(x.bErr):"Eigene Messung nicht verbunden");
 if(miss.length)h+='<div class="card note">'+miss.join("<br>")+"</div>";
 h+=block("faelle","Welche Fälle Besucher bringen",x.rows,[["Fall","k",caseLink],["Google-Klicks","gc"],["Impr.","gi"],["Pos.","pos",r=>r.gi?fmt(r.pos):"–"],["Aufrufe","v"],["Ø Zeit","avg",r=>r.v?mmss(r.avg):"–"],["Datum","d",r=>esc(r.d)],["Status","s",stat],["Land","c",r=>esc(r.c)]],null,"Alle Sprachen zusammengezählt. Google = Search Console, Aufrufe/Zeit = eigene Messung ohne Cookies. Fälle mit vielen Impressionen und wenigen Klicks brauchen einen klareren Titel.");
 if(x.google||x.own)h+=block("stumm","Fälle ohne einen einzigen Aufruf",x.silent,[["Fall","k",caseLink],["Datum","d",r=>esc(r.d)],["Status","s",stat],["Land","c",r=>esc(r.c)]],null,"Kein Google-Treffer und kein gemessener Aufruf im gewählten Zeitraum. Kandidaten für einen besseren Titel oder zum Zusammenlegen.");return h}
function renderQual(d){const x=d.data,q=x.quality;if(!q)return'<div class="card err">Falldaten der Website nicht erreichbar.</div>';
 let h=kpis([["nur eine Quelle",fmt(q.single.length)],["alte, offene Behauptungen",fmt(q.stale.length),q.stale.length>0],["DACH-Fälle ohne Kartenort",fmt(q.noPlace.length)],["Nachkontrolle fällig",fmt(q.unchecked.length)],["Zusammenfassung unter 300 Zeichen",fmt(q.thin.length)]]);
 h+=corrForm(x.gh);
 const C=[["Fall","k",caseLink],["Quellen","src"],["Datum","d",r=>esc(r.d)],["Status","s",stat],["Land","c",r=>esc(r.c)],["geprüft","chk",r=>esc(r.chk||"nie")]];
 h+=block("q1","Offene Behauptungen, die zu alt sind",q.stale,C,"corr","«unbestätigt» älter als 7 Tage oder «behauptet/berichtet» älter als 30 Tage. Laut Regeln: bestätigen, herabstufen oder löschen.");
 h+='<div class="grid">'+block("q2","Nur eine Quelle",q.single,C,"corr","Der Agent ergänzt pro Lauf bis zu 10 davon.")+block("q3","Schweiz/DE/AT/LI ohne Kartenort",q.noPlace,C,"corr","Diese Fälle fehlen auf der Karte.")+"</div>";
 h+='<div class="grid">'+block("q4","Nachkontrolle fällig",q.unchecked,C,"corr","30–365 Tage alt und seit 60 Tagen nicht geprüft (Busse, Klage, endgültige Zahl?).")+block("q5","Kurze Zusammenfassungen",q.thin,[["Fall","k",caseLink],["Zeichen","len"],["Datum","d",r=>esc(r.d)],["Status","s",stat]],"corr","Dünne Seiten können Google-Rankings drücken.")+"</div>";return h}
const LEV={high:"Betrug sehr wahrscheinlich",mid:"verdächtig",low:"wenig verdächtig",none:"keine Warnzeichen"};
function renderFb(d){const x=d.data;let h=bar([]);if(x.error)return h+'<div class="card err">'+esc(x.error)+"</div>";
 h+=kpis([["Rückmeldungen",fmt(x.total)],["übersehen (Besucher: Betrug, Check: harmlos)",fmt(x.missed),x.missed>0],["Fehlalarme (Besucher: echt, Check: Betrug)",fmt(x.false_alarms),x.false_alarms>0],["Trefferquote",x.total?pct(1-(x.missed+x.false_alarms)/x.total):"–"]]);
 const days=Object.keys(x.by_day||{}).sort().map(k=>({d:k,scam:x.by_day[k].scam,legit:x.by_day[k].legit}));
 h+='<div class="card"><h2>Rückmeldungen pro Tag</h2>'+chart(days.map(r=>({d:r.d,n:r.scam})),"n","«war Betrug»")+chart(days.map(r=>({d:r.d,n:r.legit})),"n","«war echt»")+'<p class="note">Oben «war Betrug», unten «war echt». Es wird nie der Nachrichtentext gespeichert, nur Stufe, ausgelöste Regeln und Antwort.</p></div>';
 const lv=Object.keys(x.by_level||{}).map(k=>({k:LEV[k]||k,scam:x.by_level[k].scam,legit:x.by_level[k].legit}));
 const ru=Object.keys(x.by_rule||{}).map(k=>{const s=x.by_rule[k].scam,l=x.by_rule[k].legit,t=s+l;return{k,scam:s,legit:l,share:t?l/t:0,hint:l>=3&&l/t>0.5?"oft Fehlalarm – entschärfen?":s>=5&&l/t<0.1?"zuverlässig":""}}).sort((a,b)=>b.scam+b.legit-a.scam-a.legit);
 h+='<div class="grid">'+block("fblev","Nach Ergebnis des Checks",lv,[["Ergebnis","k"],["«war Betrug»","scam"],["«war echt»","legit"]])+block("fbrule","Nach Regel",ru,[["Regel","k"],["«war Betrug»","scam"],["«war echt»","legit"],["Anteil echt","share",r=>pct(r.share)],["Hinweis","hint",r=>esc(r.hint)]],null,"Regeln, die oft bei echten Nachrichten anschlagen, machen Fehlalarme.")+"</div>";
 h+='<div class="card" id="sugg"><h2>Vorschläge des Agenten für neue Regeln</h2><p class="note">'+(x.gh?"Lädt…":"GitHub nicht verbunden (Secret GITHUB_TOKEN) – Vorschläge stehen in content/checker_suggestions.md.")+"</p></div>";return h}
function suggHtml(a){if(!a)return'<p class="note">Datei nicht lesbar.</p>';if(!a.sugg||!a.sugg.length)return'<p class="note">Keine Vorschläge.</p>';
 const open=a.sugg.filter(s=>!s.done),done=a.sugg.filter(s=>s.done);
 const li=s=>'<li'+(s.done?' class="done"':"")+'><span>'+esc(s.t)+'</span> <button class="s" data-sl="'+s.i+'" data-done="'+(s.done?0:1)+'">'+(s.done?"wieder öffnen":"erledigt")+"</button></li>";
 return'<p class="note">Neue Regeln baust du in site/assets/scamcore.js ein (die Testsammlung muss danach grün bleiben). «erledigt» setzt das Häkchen in der Datei.</p><ul class="sl">'+open.map(li).join("")+"</ul>"+(done.length?'<details><summary class="note">'+done.length+" erledigt</summary><ul class='sl'>"+done.map(li).join("")+"</ul></details>":"")}
function wireSugg(a){document.querySelectorAll("[data-sl]").forEach(b=>b.onclick=async()=>{const s=a.sugg.find(z=>String(z.i)===b.dataset.sl);b.disabled=true;b.textContent="speichert…";
 const r=await act({kind:"suggestion",line:s.i,t:s.t,done:b.dataset.done==="1"});if(r.error){b.outerHTML='<span class="err">'+esc(r.error)+"</span>";return}load(true)})}
async function loadSugg(){const box=$("#sugg");if(!box||box.textContent.indexOf("Lädt")<0)return;const r=await fetch("/admin/data?src=agent",{credentials:"same-origin"});const a=r.ok?(await r.json()).data:null;
 box.innerHTML="<h2>Vorschläge des Agenten für neue Regeln</h2>"+(a&&a.error?'<p class="err">'+esc(a.error)+"</p>":suggHtml(a));if(a)wireSugg(a)}
function renderAgent(d){const x=d.data;if(x.off)return'<div class="card"><h2>GitHub verbinden</h2><p>Der Run-Log liegt im privaten Repository. So geht es:</p><ol><li>github.com → Settings → Developer settings → Personal access tokens → <b>Fine-grained tokens</b> → Generate new token.</li><li>Repository access: <b>Only select repositories</b> → threat-radar.</li><li>Permissions → Repository → <b>Contents: Read and write</b> (nur «Read», wenn du keine Korrekturen und Häkchen aus dem Admin senden willst).</li><li>Im Cloudflare-Dashboard: Workers → cyber-warning-ai → Settings → Variables and Secrets → Secret <b>GITHUB_TOKEN</b> eintragen.</li></ol></div>';
 if(x.error)return'<div class="card err">'+esc(x.error)+"</div>";
 const wk=new Date(Date.now()-7*864e5).toISOString().slice(0,16),r7=x.runs.filter(r=>r.at>=wk),dead=x.links&&x.links.dead;
 let h=kpis([["letzter Lauf",x.last?String(x.last).slice(8,10)+"."+String(x.last).slice(5,7)+". "+String(x.last).slice(11,16):"–",x.last&&Date.now()-new Date(x.last)>36*3600e3],["Läufe (7 Tage)",fmt(r7.length)],["neue Fälle (7 Tage)",fmt(sum(r7,"nw"))],["aktualisiert (7 Tage)",fmt(sum(r7,"up"))],["Hinweise (7 Tage)",fmt(x.problems.length)],["tote Links",Array.isArray(dead)?fmt(dead.length):fmt(dead),Array.isArray(dead)?dead.length>0:dead>0]]);
 h+='<div class="card"><h2>Neue Fälle pro Tag (laut Run-Log)</h2>'+chart(x.perDay.map(r=>({d:r.d,n:r.new})),"n","neue Fälle")+'<p class="note">Fehlende Fälle, die der Abdeckungs-Check gefunden hat, sollten gegen 0 gehen: '+x.perDay.slice(-7).map(r=>esc(r.d.slice(5))+": "+fmt(r.miss)).join(" · ")+"</p></div>";
 h+=block("hinw","Hinweise des Agenten, die einen Entscheid brauchen (7 Tage)",x.problems.map(p=>({at:String(p.at).replace("T"," "),t:p.t})),[["Hinweis","t",r=>esc(r.t)],["Lauf","at",r=>esc(r.at)]],null,"Doppelte Hinweise aus mehreren Läufen sind zusammengefasst. Antworten kannst du unten als Korrektur.");
 h+=corrForm(true);
 h+=block("laeufe","Läufe",x.runs.map(r=>({...r,at:String(r.at).replace("T"," ")})),[["Zeit","at"],["Suchen","s"],["neu","nw"],["aktual.","up"],["Rückblick","bf"],["Warnungen","sc"],["Hinweise","pr"],["neue IDs","ids",r=>'<span class="note">'+esc(r.ids)+"</span>"]]);
 let lk='<div class="card"><h2>Linkprüfung</h2>';if(!x.links)lk+='<p class="note">Kein Bericht.</p>';else{lk+='<p class="note">Stand: '+esc(x.links.checked||"noch nie")+" · geprüft "+fmt(x.links.total)+" · blockiert "+fmt(x.links.blocked)+" · Fehler "+fmt(x.links.errors)+"</p>";if(Array.isArray(dead)&&dead.length)lk+='<ul class="sl">'+dead.slice(0,100).map(u=>"<li>"+esc(typeof u==="string"?u:(u.url||JSON.stringify(u)))+"</li>").join("")+"</ul>"}
 h+='<div class="grid">'+lk+'</div><div class="card"><h2>Korrekturliste (content/corrections.md)</h2><pre class="pre">'+esc(x.corr||"–")+"</pre></div></div>";
 h+='<div class="card" id="sugg"><h2>Vorschläge für den Scam-Checker</h2>'+suggHtml(x)+"</div>";return h}
function weeklyCard(x){return'<div class="card"><h2>Wochenbericht per E-Mail</h2><p class="note">Jeden Montag um 07:17 (Winterzeit) an '+esc("die Admin-Adresse")+': Besucher, Google, neue Fälle, KI-Prüfungen, Rückmeldungen, offene Qualitätspunkte und Hinweise des Agenten.</p>'+(x.mail?"":'<p class="err">Mailversand ist nicht eingerichtet: Secret RESEND_API_KEY fehlt (und die Absenderdomain muss bei Resend bestätigt sein). Die Vorschau geht trotzdem.</p>')+'<div class="bar"><button class="s" id="w-prev">Vorschau</button><button class="s p" id="w-send"'+(x.mail?"":" disabled")+'>Jetzt senden</button><span class="note" id="w-msg"></span></div><div id="w-box"></div></div>'}
function wireWeekly(){const p=$("#w-prev");if(!p)return;p.onclick=async()=>{$("#w-msg").textContent="Erstellt…";const r=await fetch("/admin/data?src=weekly&fresh=1",{credentials:"same-origin"});const d=r.ok?(await r.json()).data:{error:"HTTP "+r.status};$("#w-msg").textContent="";$("#w-box").innerHTML=d.error?'<p class="err">'+esc(d.error)+"</p>":'<div class="mailprev">'+d.html+"</div>"};
 $("#w-send").onclick=async()=>{$("#w-msg").textContent="Sendet…";const r=await act({kind:"weekly"});$("#w-msg").innerHTML=r.error?'<span class="err">'+esc(r.error)+"</span>":r.result&&r.result.off?"Mailversand nicht eingerichtet.":"Gesendet."}}

const TABS={cf:{src:"cf",keys:CF_KEYS,r:renderCF},beh:{src:"beh",keys:B_KEYS,r:renderBeh},google:{src:"google",keys:G_KEYS,r:renderG},bing:{src:"bing",r:renderBing},cases:{src:"cases",keys:[],r:renderCases},qual:{src:"own",r:renderQual},fb:{src:"fb",keys:[],r:renderFb},agent:{src:"agent",r:renderAgent},own:{src:"own",r:renderOwn}};
async function load(fresh){if(!TABS[tab])tab="cf";save();document.querySelectorAll("#tabs button").forEach(b=>b.classList.toggle("on",b.dataset.t===tab));$("#at").textContent="Lädt…";
 const T=TABS[tab],keys=T.keys||[];const q=new URLSearchParams({src:T.src,range:st.range||"30"});for(const k of keys)if(st[k])q.set(k,st[k]);if(fresh)q.set("fresh","1");
 const r=await fetch("/admin/data?"+q,{credentials:"same-origin"});if(!r.ok){$("#m").innerHTML='<p class="err">Kein Zugriff ('+r.status+"). Seite neu laden, um dich neu anzumelden.</p>";return}
 const d=await r.json();$("#m").innerHTML=T.r(d);$("#at").innerHTML="Stand "+new Date(d.at).toLocaleTimeString("de-CH")+' · <a href="#" id="reload">neu laden</a>';$("#reload").onclick=e=>{e.preventDefault();load(true)};
 wire(keys);wireCorr();wireWeekly();if(tab==="agent"&&d.data&&d.data.sugg)wireSugg(d.data);if(tab==="fb")loadSugg()}
document.querySelectorAll("#tabs button").forEach(b=>b.onclick=()=>{tab=b.dataset.t;load()});load();
</script></body></html>`;
