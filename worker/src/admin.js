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
    const days = Math.max(7, RANGES[p.range] === 30 ? 28 : RANGES[p.range]);
    const filters = [];
    if (p.q) filters.push({ dimension: "query", operator: "contains", expression: p.q });
    if (p.page) filters.push({ dimension: "page", operator: "contains", expression: p.page });
    if (p.gcountry) filters.push({ dimension: "country", operator: "equals", expression: p.gcountry });
    if (p.gdevice) filters.push({ dimension: "device", operator: "equals", expression: p.gdevice });
    const q = (dims, rowLimit) => fetch(`https://www.googleapis.com/webmasters/v3/sites/${site}/searchAnalytics/query`, {
      method: "POST", headers: { Authorization: "Bearer " + tok, "Content-Type": "application/json" },
      body: JSON.stringify({ startDate: daysAgo(days + 2), endDate: daysAgo(0), dimensions: dims, rowLimit, dataState: "all", ...(filters.length ? { dimensionFilterGroups: [{ filters }] } : {}) }),
    }).then((r) => r.json());
    const [byDay, queries, pages, countries, devices] = await Promise.all([q(["date"], 120), q(["query"], 100), q(["page"], 50), q(["country"], 30), q(["device"], 5)]);
    if (byDay.error) return { error: byDay.error.message };
    const row = (x) => ({ k: x.keys[0], clicks: x.clicks, imp: x.impressions, ctr: x.ctr, pos: x.position });
    const qs = (queries.rows || []).map(row);
    return {
      days, series: (byDay.rows || []).map(row), queries: qs, pages: (pages.rows || []).map(row),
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
  try {
    const [pages, series, flows, events, entries, recent, recentEv, hours] = await Promise.all([
      aeSql(env, `SELECT blob2 AS k, SUM(${si} * double1) AS views, SUM(${si} * double2) AS secs, SUM(${si} * double3) AS scroll, SUM(${si} * double4) AS ends FROM ${T} WHERE ${W} AND blob1 IN ('view','more') GROUP BY k ORDER BY views DESC LIMIT 100`),
      aeSql(env, `SELECT ${days === 1 ? "toStartOfHour" : "toStartOfDay"}(timestamp) AS d, SUM(${si} * double1) AS views, SUM(${si} * double2) AS secs FROM ${T} WHERE ${W} AND blob1 IN ('view','more') GROUP BY d ORDER BY d`),
      aeSql(env, `SELECT blob5 AS f, blob2 AS k, SUM(${si}) AS n FROM ${T} WHERE ${W} AND blob1 = 'view' AND blob5 LIKE '/%' GROUP BY f, k ORDER BY n DESC LIMIT 40`),
      aeSql(env, `SELECT blob3 AS ev, blob4 AS v, SUM(${si}) AS n FROM ${T} WHERE ${W} AND blob1 = 'ev' GROUP BY ev, v ORDER BY n DESC LIMIT 300`),
      aeSql(env, `SELECT blob2 AS k, SUM(${si}) AS n FROM ${T} WHERE ${W} AND blob1 = 'view' AND NOT (blob5 LIKE '/%') GROUP BY k ORDER BY n DESC LIMIT 30`),
      aeSql(env, `SELECT timestamp AS ts, blob2 AS k, double2 AS t, double3 AS sc, blob6 AS dev, blob7 AS cc, blob5 AS f, blob8 AS lang FROM ${T} WHERE ${W} AND blob1 = 'view' ORDER BY timestamp DESC LIMIT 300`),
      aeSql(env, `SELECT timestamp AS ts, blob2 AS k, blob3 AS ev, blob4 AS v, blob6 AS dev, blob7 AS cc FROM ${T} WHERE ${W} AND blob1 = 'ev' ORDER BY timestamp DESC LIMIT 200`),
      aeSql(env, `SELECT toStartOfHour(timestamp) AS h, SUM(${si} * double1) AS views FROM ${T} WHERE ${W} AND blob1 = 'view' GROUP BY h ORDER BY h`),
    ]);
    const num = (x) => Number(x) || 0;
    const pg = pages.map((x) => ({ k: x.k, views: num(x.views), avg: num(x.views) ? num(x.secs) / num(x.views) : 0, scroll: num(x.views) ? num(x.scroll) / num(x.views) : 0, ends: num(x.views) ? num(x.ends) / num(x.views) : 0 })).filter((x) => x.views > 0);
    const ev = (name) => events.filter((x) => x.ev === name).map((x) => ({ k: x.v, n: num(x.n) }));
    const search = ev("search");
    return {
      hourly: days === 1,
      series: series.map((x) => ({ d: String(x.d).replace(" ", "T"), views: num(x.views), avg: num(x.views) ? num(x.secs) / num(x.views) : 0 })),
      pages: pg, flows: flows.map((x) => ({ k: x.f + " → " + x.k, n: num(x.n) })), entries: entries.map((x) => ({ k: x.k, n: num(x.n) })),
      checks: ev("check"), ai: ev("ai"), out: ev("out"), newsletter: ev("newsletter").reduce((s, x) => s + x.n, 0),
      searchFound: search.filter((x) => x.k === "found").reduce((s, x) => s + x.n, 0),
      missing: search.filter((x) => x.k.startsWith("missing:")).map((x) => ({ k: x.k.slice(8), n: x.n })),
      recent: recent.map((x) => ({ ts: String(x.ts).replace(" ", "T") + "Z", k: x.k, t: num(x.t), sc: num(x.sc), dev: x.dev, cc: x.cc, f: x.f, lang: x.lang })),
      recentEv: recentEv.map((x) => ({ ts: String(x.ts).replace(" ", "T") + "Z", k: x.k, ev: x.ev, v: x.v, dev: x.dev, cc: x.cc })),
      hours: hours.map((x) => ({ h: String(x.h).replace(" ", "T") + "Z", n: num(x.views) })),
    };
  } catch (e) { return { error: String(e.message || e) }; }
}

// ---------- Bing (optional) ----------
async function bing(env) {
  if (!env.BING_API_KEY) return { off: true };
  try {
    const r = await fetch(`https://ssl.bing.com/webmaster/api.svc/json/GetRankAndTrafficStats?siteUrl=${encodeURIComponent("https://cyber-warning.ch/")}&apikey=${encodeURIComponent(env.BING_API_KEY)}`);
    const j = await r.json();
    return { series: (j.d || []).map((x) => ({ d: new Date(parseInt(String(x.Date).replace(/\D/g, ""), 10)).toISOString().slice(0, 10), clicks: x.Clicks, imp: x.Impressions })).slice(-30) };
  } catch (e) { return { error: String(e.message || e) }; }
}

// ---------- own numbers ----------
async function own(env) {
  const ai = [];
  for (let i = 29; i >= 0; i--) { const d = daysAgo(i); ai.push({ d, n: parseInt((await env.STORE.get(`free:${d}:all`)) || "0", 10) }); }
  let site = {};
  try {
    const [inc, meta] = await Promise.all([
      fetch("https://cyber-warning.ch/data/incidents.de.json").then((r) => r.json()),
      fetch("https://cyber-warning.ch/data/meta.json").then((r) => r.json()),
    ]);
    const items = Array.isArray(inc) ? inc : inc.items || [];
    const wk = daysAgo(7), mo = daysAgo(30);
    const by = (f) => { const o = {}; for (const x of items) { const k = f(x) || "?"; o[k] = (o[k] || 0) + 1; } return Object.entries(o).sort((a, b) => b[1] - a[1]).map(([k, n]) => ({ k, n })); };
    site = {
      updated: meta.updated, total: items.length,
      ch: items.filter((x) => JSON.stringify(x.country || "").includes("CH")).length,
      last7: items.filter((x) => (x.date || "") >= wk).length, last30: items.filter((x) => (x.date || "") >= mo).length,
      thin: items.filter((x) => String(x.summary || "").length < 300 || (x.sources || []).length < 2).length,
      byCountry: by((x) => (Array.isArray(x.country) ? x.country[0] : x.country)).slice(0, 10),
      byType: by((x) => x.type).slice(0, 10), byMonth: by((x) => String(x.date || "").slice(0, 7)).sort((a, b) => (a.k < b.k ? -1 : 1)),
    };
  } catch { /* ignore */ }
  let fb = null;
  try { const l = await env.STORE.list({ prefix: "fb:", limit: 1000 }); fb = l.keys.length; } catch { /* ignore */ }
  return { ai, site, feedback: fb };
}

export async function adminData(env, ctx, sp) {
  const p = params(sp);
  const src = ["cf", "google", "own", "bing", "beh"].includes(sp.get("src")) ? sp.get("src") : "cf";
  const k = "admin:v2:" + src + ":" + JSON.stringify(p);
  if (!sp.has("fresh")) { const c = await env.STORE.get(k, "json"); if (c) return c; }
  const data = src === "beh" ? await behaviour(env, p) : src === "cf" ? await cloudflare(env, p) : src === "google" ? await google(env, p) : src === "bing" ? await bing(env) : await own(env);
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
.note{color:var(--m);font-size:12px}.err{color:var(--r)}svg text{font-size:10px;fill:#6b7280}.tbl{max-height:420px;overflow:auto}
</style></head><body>
<header><h1>Cyber Warning · Statistik</h1><nav id="tabs"><button data-t="cf" class="on">Besucher</button><button data-t="beh">Verhalten</button><button data-t="google">Google-Suche</button><button data-t="own">Inhalte &amp; KI</button></nav><span class="note" id="at"></span></header>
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
 return'<div class="tbl"><table data-id="'+id+'"><tr>'+cols.map((c,i)=>'<th class="'+(i?"n":"")+'" data-i="'+i+'">'+c[0]+"</th>").join("")+"</tr>"+rows.map((r,ri)=>'<tr class="'+(click?"c":"")+'" data-r="'+ri+'">'+cols.map((c,i)=>{const v=typeof c[2]=="function"?c[2](r):(i?fmt(r[c[1]]):esc(r[c[1]]));return'<td class="'+(i?"n":"w")+'">'+v+(i===1?'<div class="meter"><i style="width:'+(100*(r[c[1]]||0)/mx)+'%"></i></div>':"")+"</td>"}).join("")+"</tr>").join("")+"</table></div>"}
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
 $("#f-go").onclick=()=>{st.range=v("range");for(const k of keys){const x=v(k);if(x!==undefined)st[k]=k==="country"||k==="notcountry"?x.toUpperCase().replace(/\\s/g,""):x}load()};
 $("#f-range").onchange=$("#f-go").onclick;document.querySelectorAll(".bar input").forEach(i=>i.onkeydown=e=>{if(e.key==="Enter")$("#f-go").onclick()});
 $("#f-clear").onclick=()=>{for(const k of keys)delete st[k];load()};$("#f-fresh").onclick=()=>load(true);
 document.querySelectorAll(".chip").forEach(c=>c.onclick=()=>{delete st[c.dataset.k];load()});
 document.querySelectorAll("[data-csv]").forEach(a=>a.onclick=()=>csv(a.dataset.csv));
 document.querySelectorAll("table[data-id]").forEach(t=>{const T=tables[t.dataset.id];
  t.querySelectorAll("th").forEach(th=>th.onclick=()=>{const c=T.cols[th.dataset.i][1];T.desc=T.sortc===c?!T.desc:true;T.sortc=c;T.rows.sort((a,b)=>(a[c]>b[c]?1:a[c]<b[c]?-1:0)*(T.desc?-1:1));t.outerHTML=table(t.dataset.id,T.rows,T.cols,!!T.filterKey);wire(keys)});
  if(T.filterKey)t.querySelectorAll("tr.c").forEach(tr=>tr.onclick=()=>{const r=T.rows[tr.dataset.r];st[T.filterKey]=T.filterKey==="page"?r.k.replace("https://cyber-warning.ch",""):r.k;load()})})}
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
 h+='<div class="kpis">'+[["Klicks",fmt(c)],["Impressionen",fmt(i)],["Klickrate",i?pct(c/i):"–"],["Ø Position",i?fmt(pos):"–"],["Suchbegriffe",fmt(x.queries.length)+(x.queries.length>=100?"+":"")]].map(k=>'<div class="card k"><b>'+k[1]+"</b><span>"+k[0]+" ("+x.days+" Tage)</span></div>").join("")+"</div>";
 h+='<div class="card"><h2>Impressionen und Klicks pro Tag</h2>'+chart(x.series.map(r=>({d:r.k,imp:r.imp})),"imp","Impressionen")+chart(x.series.map(r=>({d:r.k,clicks:r.clicks})),"clicks","Klicks")+'<p class="note">Oben Impressionen (wie oft die Seite in Google erschien), unten Klicks. Google-Daten sind 2–3 Tage verzögert; die letzten Tage sind vorläufig.</p></div>';
 const C=[["Eintrag","k"],["Klicks","clicks"],["Impr.","imp"],["CTR","ctr",r=>pct(r.ctr)],["Pos.","pos",r=>fmt(r.pos)]];
 if(x.chances.length)h+=block("chancen","Chancen: oft gesehen, selten geklickt",x.chances,C,"q","Position 4–20 und Klickrate unter 5 %. Hier lohnt sich ein besserer Titel oder ein eigener Ratgeber.");
 h+='<div class="grid">'+block("suchbegriffe","Suchbegriffe",x.queries,C,"q")+block("gseiten","Seiten in Google",x.pages,[["Seite","k",r=>esc(r.k.replace("https://cyber-warning.ch",""))]].concat(C.slice(1)),"page")+"</div>";
 h+='<div class="grid">'+block("glaender","Länder",x.countries,[["Land","k",r=>esc(g3(r.k))]].concat(C.slice(1)),"gcountry")+block("ggeraete","Geräte",x.devices,C,"gdevice")+"</div>";return h}

const mmss=s=>{s=Math.round(s||0);return s<60?s+" s":Math.floor(s/60)+" min "+String(s%60).padStart(2,"0")+" s"};
function renderBeh(d){const x=d.data;let h=bar(B_KEYS);if(x.off)return h+'<div class="card note">Nicht verbunden.</div>';if(x.error)return h+'<div class="card err">'+esc(x.error)+'</div>';
 const v=sum(x.pages,"views"),avg=v?x.pages.reduce((s,r)=>s+r.avg*r.views,0)/v:0,ends=v?x.pages.reduce((s,r)=>s+r.ends*r.views,0)/v:0,chk=sum(x.checks,"n"),ai=sum(x.ai,"n"),miss=sum(x.missing,"n");
 h+='<div class="kpis">'+[["Seitenaufrufe (gemessen)",fmt(v)],["Ø aktive Lesezeit",mmss(avg)],["bis zum Ende gelesen",pct(ends)],["Nachrichten geprüft",fmt(chk)],["KI-Prüfungen",fmt(ai)],["Firmen-Suchen gefunden / nicht",fmt(x.searchFound)+" / "+fmt(miss)],["Newsletter-Anmeldungen",fmt(x.newsletter)]].map(k=>'<div class="card k"><b>'+k[1]+"</b><span>"+k[0]+"</span></div>").join("")+"</div>";
 h+='<div class="card"><h2>Ø aktive Lesezeit '+(x.hourly?"pro Stunde":"pro Tag")+'</h2>'+chart(x.series.map(r=>({d:x.hourly?r.d:r.d.slice(0,10),avg:Math.round(r.avg)})),"avg","Sekunden",x.hourly)+'<p class="note">Eigene Messung ohne Cookies und ohne IP-Adressen: Es zählt nur die Zeit, in der der Tab sichtbar ist. Startet am Tag der Einführung – ältere Tage sind leer.</p></div>';
 h+=block("bseiten","Seiten: Lesezeit und Scrolltiefe",x.pages,[["Seite","k"],["Aufrufe","views"],["Ø Zeit","avg",r=>mmss(r.avg)],["Ø gescrollt","scroll",r=>Math.round(r.scroll)+" %"],["bis Ende","ends",r=>pct(r.ends)]],"path","Kurze Zeit und wenig Scrollen = Leute finden nicht, was sie suchen. Klick auf eine Zeile filtert.");
 h+='<div class="grid">'+block("flows","Wege: von Seite → zu Seite",x.flows,[["Weg","k"],["Anzahl","n"]])+block("einstieg","Einstiegsseiten (von aussen)",x.entries,[["Seite","k"],["Besuche","n"]],"path")+"</div>";
 h+='<div class="grid">'+block("fehlt","Gesucht, aber nicht gefunden",x.missing,[["Suchbegriff (Firma prüfen)","k"],["Anzahl","n"]],null,"Firmen, nach denen gesucht wurde, zu denen es keinen Fall gibt – Kandidaten für den Agenten.")+block("check","Nachrichten-Check: Ergebnis",x.checks.map(r=>({k:{high:"Betrug sehr wahrscheinlich",mid:"verdächtig",low:"wenig verdächtig",none:"keine Warnzeichen"}[r.k]||r.k,n:r.n})),[["Ergebnis","k"],["Anzahl","n"]])+"</div>";
 h+='<div class="grid">'+block("kiv","KI-Prüfung: Urteil",x.ai.map(r=>({k:{scam:"Betrug",likely_scam:"wahrscheinlich Betrug",unclear:"unklar",likely_legit:"wahrscheinlich echt"}[r.k]||r.k,n:r.n})),[["Urteil","k"],["Anzahl","n"]])+block("out","Klicks auf andere Websites",x.out,[["Ziel","k"],["Klicks","n"]],null,"z. B. Meldestellen, Quellen, Have I Been Pwned")+"</div>";
 const HB=Array.from({length:24},(_,i)=>({d:String(i).padStart(2,"0")+"h",n:0})),WD=["Mo","Di","Mi","Do","Fr","Sa","So"].map(d=>({d,n:0}));(x.hours||[]).forEach(r=>{const t=new Date(r.h);HB[t.getHours()].n+=r.n;WD[(t.getDay()+6)%7].n+=r.n});
 h+='<div class="grid"><div class="card"><h2>Tageszeit (Schweizer Zeit)</h2>'+chart(HB,"n","Aufrufe")+'</div><div class="card"><h2>Wochentag</h2>'+chart(WD,"n","Aufrufe")+"</div></div>";
 const tm=s=>new Date(s).toLocaleString("de-CH",{day:"2-digit",month:"2-digit",hour:"2-digit",minute:"2-digit"});
 const EVN={check:"Nachricht geprüft",ai:"KI-Prüfung",search:"Firma gesucht",out:"Link nach aussen",newsletter:"Newsletter"};
 h+=block("einzeln","Einzelne Seitenaufrufe (neueste zuerst)",(x.recent||[]).map(r=>({...r,when:tm(r.ts)})),[["Zeit","when"],["Seite","k"],["Dauer","t",r=>mmss(r.t)],["gescrollt","sc",r=>Math.round(r.sc)+" %"],["Gerät","dev",r=>r.dev==="mobile"?"Handy":"Computer"],["Land","cc"],["kam von","f",r=>esc(r.f||"direkt")]],null,"Jede Zeile ist ein Seitenaufruf ohne Kennung – aufeinanderfolgende Aufrufe derselben Person lassen sich nicht verbinden. «kam von» zeigt die vorherige Seite auf cyber-warning.ch oder die verweisende Website. Dauer = sichtbare Zeit bis zum ersten Verlassen des Tabs.");
 h+=block("einzelev","Einzelne Aktionen (neueste zuerst)",(x.recentEv||[]).map(r=>({...r,when:tm(r.ts)})),[["Zeit","when"],["Aktion","ev",r=>esc(EVN[r.ev]||r.ev)],["Detail","v"],["Seite","k"],["Gerät","dev",r=>r.dev==="mobile"?"Handy":"Computer"],["Land","cc"]],null,"Ergebnis des Checks (nie der Text), gesuchte Firma nur wenn nicht gefunden, angeklickte Domain.");
 return h}
function renderOwn(d){const x=d.data,s=x.site||{};let h='<div class="kpis">'+[["Vorfälle total",fmt(s.total)],["davon Schweiz",fmt(s.ch)],["neu (7 Tage)",fmt(s.last7)],["neu (30 Tage)",fmt(s.last30)],["noch dünne Fälle",fmt(s.thin)],["KI-Prüfungen heute",fmt((x.ai.at(-1)||{}).n)],["KI-Prüfungen 30 Tage",fmt(sum(x.ai,"n"))],["Rückmeldungen (90 T.)",fmt(x.feedback)]].map(k=>'<div class="card k"><b>'+k[1]+"</b><span>"+k[0]+"</span></div>").join("")+"</div>";
 h+='<div class="card"><h2>KI-Prüfungen pro Tag</h2>'+chart(x.ai,"n","Prüfungen")+'<p class="note">Limit: 5 pro Person und Tag, 1000 insgesamt. Agent-Daten zuletzt aktualisiert: '+(s.updated?new Date(s.updated).toLocaleString("de-CH"):"–")+"</p></div>";
 h+='<div class="card"><h2>Erfasste Vorfälle pro Monat</h2>'+chart((s.byMonth||[]).map(r=>({d:r.k+"-01",n:r.n})),"n","Vorfälle")+"</div>";
 h+='<div class="grid">'+block("vlaender","Vorfälle nach Land",(s.byCountry||[]).map(r=>({k:r.k,n:r.n})),[["Land","k",r=>esc(cname(r.k))],["Fälle","n"]])+block("vtyp","Vorfälle nach Art",s.byType||[],[["Art","k"],["Fälle","n"]])+"</div>";return h}
async function load(fresh){save();document.querySelectorAll("#tabs button").forEach(b=>b.classList.toggle("on",b.dataset.t===tab));$("#at").textContent="Lädt…";
 const keys=tab==="cf"?CF_KEYS:tab==="beh"?B_KEYS:tab==="google"?G_KEYS:[];const q=new URLSearchParams({src:tab,range:st.range||"30"});for(const k of keys)if(st[k])q.set(k,st[k]);if(fresh)q.set("fresh","1");
 const r=await fetch("/admin/data?"+q,{credentials:"same-origin"});if(!r.ok){$("#m").innerHTML='<p class="err">Kein Zugriff ('+r.status+"). Seite neu laden, um dich neu anzumelden.</p>";return}
 const d=await r.json();$("#m").innerHTML=tab==="cf"?renderCF(d):tab==="beh"?renderBeh(d):tab==="google"?renderG(d):renderOwn(d);$("#at").textContent="Stand "+new Date(d.at).toLocaleTimeString("de-CH");if(keys.length)wire(keys);else document.querySelectorAll("[data-csv]").forEach(a=>a.onclick=()=>csv(a.dataset.csv))}
document.querySelectorAll("#tabs button").forEach(b=>b.onclick=()=>{tab=b.dataset.t;load()});load();
</script></body></html>`;
