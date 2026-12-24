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

// ---------- Cloudflare Web Analytics (real visitors, no bots) ----------
async function cloudflare(env, days) {
  if (!env.CF_ANALYTICS_TOKEN || !env.CF_ACCOUNT_ID || !env.CF_WA_SITE_TAG) return { off: true };
  const f = `{ siteTag_in: $s, date_geq: $from, date_leq: $to, bot: 0 }`;
  const query = `query($a: String!, $s: [String!], $from: Date!, $to: Date!) { viewer { accounts(filter: { accountTag: $a }) {
    byDay: rumPageloadEventsAdaptiveGroups(limit: 100, orderBy: [date_ASC], filter: ${f}) { count sum { visits } dimensions { date } }
    pages: rumPageloadEventsAdaptiveGroups(limit: 15, orderBy: [count_DESC], filter: ${f}) { count dimensions { requestPath } }
    countries: rumPageloadEventsAdaptiveGroups(limit: 10, orderBy: [count_DESC], filter: ${f}) { count dimensions { countryName } }
    refs: rumPageloadEventsAdaptiveGroups(limit: 10, orderBy: [count_DESC], filter: ${f}) { count dimensions { refererHost } }
    devices: rumPageloadEventsAdaptiveGroups(limit: 5, orderBy: [count_DESC], filter: ${f}) { count dimensions { deviceType } }
  } } }`;
  const r = await fetch("https://api.cloudflare.com/client/v4/graphql", {
    method: "POST",
    headers: { Authorization: "Bearer " + env.CF_ANALYTICS_TOKEN, "Content-Type": "application/json" },
    body: JSON.stringify({ query, variables: { a: env.CF_ACCOUNT_ID, s: env.CF_WA_SITE_TAG.split(",").map((x) => x.trim()).filter(Boolean), from: daysAgo(days - 1), to: daysAgo(0) } }),
  });
  const j = await r.json().catch(() => ({}));
  const a = j?.data?.viewer?.accounts?.[0];
  if (!a) return { error: (j.errors && j.errors[0] && j.errors[0].message) || "HTTP " + r.status };
  const pick = (rows, k) => rows.map((x) => ({ k: x.dimensions[k] || "(direkt)", n: x.count }));
  return {
    days: a.byDay.map((x) => ({ d: x.dimensions.date, views: x.count, visits: x.sum.visits })),
    pages: pick(a.pages, "requestPath"), countries: pick(a.countries, "countryName"),
    refs: pick(a.refs, "refererHost"), devices: pick(a.devices, "deviceType"),
  };
}

// ---------- Google Search Console ----------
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
async function google(env, days) {
  if (!env.GSC_SA_JSON) return { off: true };
  try {
    const tok = await googleToken(env);
    const site = encodeURIComponent(env.GSC_SITE || "sc-domain:cyber-warning.ch");
    const q = (dims, rowLimit) => fetch(`https://www.googleapis.com/webmasters/v3/sites/${site}/searchAnalytics/query`, {
      method: "POST", headers: { Authorization: "Bearer " + tok, "Content-Type": "application/json" },
      body: JSON.stringify({ startDate: daysAgo(days + 2), endDate: daysAgo(0), dimensions: dims, rowLimit, dataState: "all" }),
    }).then((r) => r.json());
    const [byDay, queries, pages] = await Promise.all([q(["date"], 100), q(["query"], 25), q(["page"], 15)]);
    if (byDay.error) return { error: byDay.error.message };
    const row = (x) => ({ k: x.keys[0], clicks: x.clicks, imp: x.impressions, ctr: x.ctr, pos: x.position });
    return { days: (byDay.rows || []).map(row), queries: (queries.rows || []).map(row), pages: (pages.rows || []).map(row) };
  } catch (e) { return { error: String(e.message || e) }; }
}

// ---------- Bing (optional) ----------
async function bing(env) {
  if (!env.BING_API_KEY) return { off: true };
  try {
    const r = await fetch(`https://ssl.bing.com/webmaster/api.svc/json/GetRankAndTrafficStats?siteUrl=${encodeURIComponent("https://cyber-warning.ch/")}&apikey=${encodeURIComponent(env.BING_API_KEY)}`);
    const j = await r.json();
    const rows = (j.d || []).map((x) => ({ d: new Date(parseInt(String(x.Date).replace(/\D/g, ""), 10)).toISOString().slice(0, 10), clicks: x.Clicks, imp: x.Impressions }));
    return { days: rows.slice(-30) };
  } catch (e) { return { error: String(e.message || e) }; }
}

// ---------- own numbers ----------
async function own(env) {
  const ai = [];
  for (let i = 13; i >= 0; i--) { const d = daysAgo(i); ai.push({ d, n: parseInt((await env.STORE.get(`free:${d}:all`)) || "0", 10) }); }
  let site = {};
  try {
    const [inc, meta] = await Promise.all([
      fetch("https://cyber-warning.ch/data/incidents.de.json").then((r) => r.json()),
      fetch("https://cyber-warning.ch/data/meta.json").then((r) => r.json()),
    ]);
    const items = Array.isArray(inc) ? inc : inc.items || [];
    const wk = daysAgo(7);
    site = { updated: meta.updated, total: items.length, ch: items.filter((x) => JSON.stringify(x.country || "").includes("CH")).length, last7: items.filter((x) => (x.date || "") >= wk).length };
  } catch { /* ignore */ }
  return { ai, site };
}

export async function adminData(env, ctx, fresh) {
  const k = "admin:stats:v1";
  if (!fresh) { const c = await env.STORE.get(k, "json"); if (c) return c; }
  const [cf, gsc, bg, me] = await Promise.all([cloudflare(env, 30), google(env, 28), bing(env), own(env)]);
  const out = { at: new Date().toISOString(), cloudflare: cf, google: gsc, bing: bg, own: me };
  ctx.waitUntil(env.STORE.put(k, JSON.stringify(out), { expirationTtl: 3600 }));
  return out;
}

export const ADMIN_HTML = `<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow">
<title>Cyber Warning – Statistik</title><style>
:root{--b:#e5e7eb;--t:#111827;--m:#6b7280;--r:#dc2626;--g:#16a34a}*{box-sizing:border-box}body{margin:0;font:15px/1.45 system-ui,sans-serif;color:var(--t);background:#f6f7f9}
header{display:flex;justify-content:space-between;align-items:center;padding:14px 18px;background:#fff;border-bottom:1px solid var(--b)}h1{font-size:18px;margin:0}
main{max-width:1100px;margin:0 auto;padding:16px;display:grid;gap:16px}.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.card{background:#fff;border:1px solid var(--b);border-radius:12px;padding:14px}.k b{display:block;font-size:26px}.k span{color:var(--m);font-size:13px}
h2{font-size:16px;margin:0 0 10px}.two{display:grid;grid-template-columns:1fr 1fr;gap:16px}@media(max-width:760px){.two{grid-template-columns:1fr}}
table{width:100%;border-collapse:collapse;font-size:14px}td,th{padding:5px 4px;border-bottom:1px solid #f0f0f0;text-align:left}td.n,th.n{text-align:right;white-space:nowrap}
.bars{display:flex;align-items:flex-end;gap:2px;height:110px}.bars i{flex:1;background:#2563eb;border-radius:2px 2px 0 0;min-height:1px}.bars i:hover{background:var(--r)}
.note{color:var(--m);font-size:13px}.err{color:var(--r)}button{font:inherit;padding:6px 12px;border:1px solid var(--b);border-radius:8px;background:#fff;cursor:pointer}
</style></head><body><header><h1>Cyber Warning · Statistik</h1><div><span class="note" id="at"></span> <button id="re">Neu laden</button></div></header><main id="m"><p class="note">Lädt…</p></main>
<script>
const $=s=>document.querySelector(s),fmt=n=>(n==null?"–":Number(n).toLocaleString("de-CH")),pct=x=>(x*100).toFixed(1)+" %";
const esc=s=>String(s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const bars=(rows,key,lab)=>{const mx=Math.max(1,...rows.map(r=>r[key]));return '<div class="bars">'+rows.map(r=>'<i style="height:'+(r[key]/mx*100)+'%" title="'+esc(r.d||r.k)+': '+fmt(r[key])+' '+lab+'"></i>').join("")+"</div>"};
const tbl=(rows,cols)=>'<table><tr>'+cols.map(c=>'<th class="'+(c[2]||"")+'">'+c[0]+"</th>").join("")+"</tr>"+rows.map(r=>"<tr>"+cols.map(c=>'<td class="'+(c[2]||"")+'">'+(typeof c[1]=="function"?c[1](r):esc(r[c[1]]))+"</td>").join("")+"</tr>").join("")+"</table>";
const state=(x,name)=>x.off?'<p class="note">'+name+' ist noch nicht verbunden.</p>':x.error?'<p class="err">'+name+': '+esc(x.error)+'</p>':"";
function render(d){
 $("#at").textContent="Stand "+new Date(d.at).toLocaleString("de-CH");
 const cf=d.cloudflare,g=d.google,o=d.own;let h="";
 const sum=(a,k)=>a.reduce((s,r)=>s+(r[k]||0),0);
 const cfd=cf.days||[],gd=g.days||[];
 const last7=a=>a.slice(-7);
 h+='<div class="kpis">'+[
  ["Besuche 7 Tage",fmt(sum(last7(cfd),"visits"))],["Besuche 30 Tage",fmt(sum(cfd,"visits"))],["Seitenaufrufe 30 Tage",fmt(sum(cfd,"views"))],
  ["Google-Klicks 28 T.",fmt(sum(gd,"clicks"))],["Google-Impressionen 28 T.",fmt(sum(gd,"imp"))],
  ["KI-Prüfungen heute",fmt((o.ai.at(-1)||{}).n)],["Vorfälle total",fmt(o.site.total)],["Neue Vorfälle 7 T.",fmt(o.site.last7)]
 ].map(k=>'<div class="card k"><b>'+k[1]+"</b><span>"+k[0]+"</span></div>").join("")+"</div>";
 h+='<div class="card"><h2>Besuche pro Tag (Cloudflare, ohne Bots)</h2>'+state(cf,"Cloudflare")+(cfd.length?bars(cfd,"visits","Besuche"):"")+"</div>";
 if(!cf.off&&!cf.error)h+='<div class="two"><div class="card"><h2>Meistbesuchte Seiten</h2>'+tbl(cf.pages,[["Seite","k"],["Aufrufe",r=>fmt(r.n),"n"]])+'</div><div class="card"><h2>Herkunft</h2>'+tbl(cf.refs,[["Von","k"],["Aufrufe",r=>fmt(r.n),"n"]])+'<h2 style="margin-top:14px">Länder</h2>'+tbl(cf.countries,[["Land","k"],["Aufrufe",r=>fmt(r.n),"n"]])+"</div></div>";
 h+='<div class="card"><h2>Google-Suche: Klicks pro Tag</h2>'+state(g,"Google Search Console")+(gd.length?bars(gd.map(r=>({d:r.k,clicks:r.clicks})),"clicks","Klicks"):"")+'<p class="note">Google-Daten sind etwa 2 Tage verzögert.</p></div>';
 if(!g.off&&!g.error)h+='<div class="two"><div class="card"><h2>Suchanfragen</h2>'+tbl(g.queries,[["Suchbegriff","k"],["Klicks",r=>fmt(r.clicks),"n"],["Impr.",r=>fmt(r.imp),"n"],["Pos.",r=>r.pos.toFixed(1),"n"]])+'</div><div class="card"><h2>Seiten in Google</h2>'+tbl(g.pages,[["Seite",r=>esc(r.k.replace("https://cyber-warning.ch",""))],["Klicks",r=>fmt(r.clicks),"n"],["CTR",r=>pct(r.ctr),"n"]])+"</div></div>";
 const b=d.bing;if(!b.off)h+='<div class="card"><h2>Bing</h2>'+state(b,"Bing")+(b.days?tbl(b.days.slice(-7).reverse(),[["Tag","d"],["Klicks",r=>fmt(r.clicks),"n"],["Impr.",r=>fmt(r.imp),"n"]]):"")+"</div>";
 h+='<div class="card"><h2>KI-Prüfungen pro Tag</h2>'+bars(o.ai,"n","Prüfungen")+'<p class="note">Letzte 14 Tage. Agent-Daten zuletzt aktualisiert: '+(o.site.updated?new Date(o.site.updated).toLocaleString("de-CH"):"–")+"</p></div>";
 $("#m").innerHTML=h;
}
async function load(fresh){$("#at").textContent="Lädt…";const r=await fetch("/admin/data"+(fresh?"?fresh=1":""),{credentials:"same-origin"});if(!r.ok){$("#m").innerHTML='<p class="err">Kein Zugriff ('+r.status+').</p>';return}render(await r.json())}
$("#re").onclick=()=>load(true);load(false);
</script></body></html>`;
