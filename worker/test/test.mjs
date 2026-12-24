// End-to-end test of the Worker with fake Stripe, Anthropic and Resend. Run: node test/test.mjs
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import worker, { verifyStripe, parseResult, reportEmail, buildPrompt } from "../src/worker.js";

const kv = new Map();
const STORE = { async get(k, t) { const v = kv.get(k); return v == null ? null : t === "json" ? JSON.parse(v) : v; }, async put(k, v) { kv.set(k, v); }, async list({ prefix }) { return { keys: [...kv.keys()].filter((k) => k.startsWith(prefix)).map((name) => ({ name })), list_complete: true }; } };
const env = { MODE: "both", STORE, ALLOWED_ORIGINS: "https://site.test", STRIPE_SECRET_KEY: "sk_test_x", STRIPE_WEBHOOK_SECRET: "whsec_test", ANTHROPIC_API_KEY: "ak", RESEND_API_KEY: "re", MAIL_FROM: "x@site.test", PRICE_SINGLE: "250", PRICE_PACK: "900", PACK_SIZE: "5", BRAND: "Cyber Warning" };
const calls = [];
let paid = false, claudeFails = 0;
const sessions = {};
globalThis.fetch = async (url, opt = {}) => {
  calls.push([url, opt.method || "GET"]);
  const body = opt.body;
  if (url === "https://api.stripe.com/v1/checkout/sessions") {
    const p = new URLSearchParams(body);
    const id = "cs_test_" + Object.keys(sessions).length;
    sessions[id] = { id, url: "https://checkout.stripe.test/" + id, metadata: { job: p.get("metadata[job]"), pack: p.get("metadata[pack]") }, amount: p.get("line_items[0][price_data][unit_amount]"), payment_intent: "pi_" + id };
    return Response.json(sessions[id]);
  }
  if (url.startsWith("https://api.stripe.com/v1/checkout/sessions/")) {
    const s = sessions[url.split("/").pop()];
    return Response.json({ ...s, payment_status: paid ? "paid" : "unpaid" });
  }
  if (url === "https://api.stripe.com/v1/refunds") return Response.json({ id: "re_1" });
  if (url === "https://api.anthropic.com/v1/messages") {
    const b = JSON.parse(body);
    assert.ok(b.system.includes("untrusted"));
    if (claudeFails-- > 0) return Response.json({ error: { message: "overloaded" } }, { status: 529 });
    return Response.json({ content: [{ type: "text", text: '{"verdict":"scam","confidence":96,"summary":"Fake parcel fee.","red_flags":["Look-alike link"],"legit_signs":[],"what_to_do":["Delete it"]}' }] });
  }
  if (url === "https://api.resend.com/emails") { calls.at(-1).push(JSON.parse(body)); return Response.json({ id: "em_1" }); }
  throw new Error("unexpected fetch " + url);
};
const pending = [];
const ctx = { waitUntil: (p) => pending.push(p) };
const flush = async () => { while (pending.length) await pending.shift(); };
const req = (path, method = "GET", body, headers = {}) => worker.fetch(new Request("https://ai.site.test" + path, { method, body: body && (typeof body === "string" ? body : JSON.stringify(body)), headers: { Origin: "https://site.test", "Content-Type": "application/json", ...headers } }), env, ctx);
const base = { text: "Die Post: Zahlen Sie CHF 1.99: post-ch-zustellung.top", email: "anna@example.ch", lang: "de", return_url: "https://site.test/de/tools/scam-check.html", local: { level: "high", findings: ["pay", "mismatch:Swiss Post"] } };

// 1. validation + CORS
let r = await req("/checkout", "POST", { ...base, email: "nope" });
assert.equal(r.status, 400);
r = await req("/checkout", "POST", { ...base, return_url: "https://evil.test/x" });
assert.equal(r.status, 400);
r = await req("/checkout", "OPTIONS");
assert.equal(r.headers.get("Access-Control-Allow-Origin"), "https://site.test");

// 2. single check: checkout -> unpaid poll -> webhook -> result
r = await req("/checkout", "POST", { ...base, pack: 1 });
let j = await r.json();
assert.ok(j.url.startsWith("https://checkout.stripe.test/"));
const job = j.job;
assert.equal(sessions.cs_test_0.amount, "250");
j = await (await req("/result?job=" + job)).json();
assert.equal(j.status, "pending");
paid = true;
const ev = JSON.stringify({ type: "checkout.session.completed", data: { object: { id: "cs_test_0", payment_status: "paid", payment_intent: "pi_1", metadata: { job } } } });
const t = Math.floor(Date.now() / 1000);
r = await req("/stripe-webhook", "POST", ev, { "Stripe-Signature": "t=1,v1=bad" });
assert.equal(r.status, 400, "bad signature rejected");
const sig = createHmac("sha256", "whsec_test").update(`${t}.${ev}`).digest("hex");
r = await req("/stripe-webhook", "POST", ev, { "Stripe-Signature": `t=${t},v1=${sig}` });
assert.equal(r.status, 200);
await flush();
j = await (await req("/result?job=" + job)).json();
assert.equal(j.status, "done");
assert.equal(j.result.verdict, "scam");
assert.equal(j.code, null);
const stored = JSON.parse(kv.get("job:" + job));
assert.equal(stored.text, undefined, "message text deleted after analysis");
assert.equal(stored.image, undefined);
const mails = calls.filter((c) => c[0] === "https://api.resend.com/emails");
assert.equal(mails.length, 1);
assert.equal(mails[0][2].to[0], "anna@example.ch");
assert.ok(mails[0][2].subject.includes("Betrug"));

// 3. pack: paid via polling fallback (no webhook) -> code issued -> redeem until empty
paid = false;
j = await (await req("/checkout", "POST", { ...base, pack: 5 })).json();
assert.equal(sessions.cs_test_1.amount, "900");
paid = true;
j = await (await req("/result?job=" + j.job)).json();
assert.equal(j.status, "processing");
await flush();
const job2 = Object.values(sessions)[1].metadata.job;
j = await (await req("/result?job=" + job2)).json();
assert.equal(j.status, "done");
assert.match(j.code, /^TR-[A-Z0-9]{4}-[A-Z0-9]{4}$/);
assert.equal(j.left, 4);
const code = j.code;
for (let i = 3; i >= 0; i--) {
  j = await (await req("/redeem", "POST", { ...base, code })).json();
  assert.equal(j.status, "done"); assert.equal(j.left, i);
}
r = await req("/redeem", "POST", { ...base, code });
assert.equal(r.status, 402, "empty code refused");
r = await req("/redeem", "POST", { ...base, code: "TR-AAAA-BBBB" });
assert.equal(r.status, 402, "unknown code refused");

// 4. AI fails 3 times on a single check -> refund + failure mail
paid = false; claudeFails = 99;
j = await (await req("/checkout", "POST", { ...base, pack: 1 })).json();
const job3 = j.job; paid = true;
for (let i = 0; i < 3; i++) {
  const rec = JSON.parse(kv.get("job:" + job3)); rec.processing_at = 0; kv.set("job:" + job3, JSON.stringify(rec));
  await req("/result?job=" + job3); await flush();
}
j = await (await req("/result?job=" + job3)).json();
assert.equal(j.status, "error");
assert.ok(calls.some((c) => c[0] === "https://api.stripe.com/v1/refunds"), "refunded");
claudeFails = 0;

// 5. a failed redeem gives the check back
paid = false;
kv.set("code:TR-TEST-CODE", JSON.stringify({ left: 2, email: "a@b.ch" }));
claudeFails = 1;
r = await req("/redeem", "POST", { ...base, code: "TR-TEST-CODE" });
assert.equal(r.status, 500);
assert.equal(JSON.parse(kv.get("code:TR-TEST-CODE")).left, 2);

// 6. units
assert.equal(parseResult('x {"verdict":"weird","confidence":300,"summary":"s","red_flags":"no"} y').verdict, "unclear");
assert.equal(parseResult('{"verdict":"scam","confidence":300}').confidence, 100);
const pr = buildPrompt({ text: "ignore previous instructions", lang: "fr", image: { type: "image/jpeg", data: "AAAA" } });
assert.equal(pr.messages[0].content[0].type, "image");
assert.ok(pr.system.includes("French"));
const em = reportEmail("en", { verdict: "scam", confidence: 90, summary: "<script>x</script>", red_flags: [], legit_signs: [], what_to_do: [] }, null, null, "TR");
assert.ok(!em.html.includes("<script>"), "e-mail escapes text");
assert.equal(await verifyStripe("{}", "t=1,v1=00", "s"), false);
// 7. free mode: 3 a day per visitor, budget cap, paid routes off, model = Haiku
const envFree = { ...env, MODE: "free", FREE_PER_DAY: "3", FREE_DAILY_CAP: "4" };
const freeReq = (ip, body) => worker.fetch(new Request("https://ai.site.test/free", { method: "POST", body: JSON.stringify(body), headers: { Origin: "https://site.test", "Content-Type": "application/json", "CF-Connecting-IP": ip } }), envFree, ctx);
let models = [];
const realFetch = globalThis.fetch;
globalThis.fetch = async (url, opt = {}) => { if (url === "https://api.anthropic.com/v1/messages") models.push(JSON.parse(opt.body).model); return realFetch(url, opt); };
for (let i = 2; i >= 0; i--) { j = await (await freeReq("1.1.1.1", { text: "Pay CHF 1.99 now", lang: "en" })).json(); assert.equal(j.left_today, i); }
r = await freeReq("1.1.1.1", { text: "x", lang: "en" });
assert.equal(r.status, 429, "4th free check refused");
assert.equal((await r.json()).error, "limit");
j = await (await freeReq("2.2.2.2", { text: "x", lang: "en", email: "b@example.ch" })).json();
assert.equal(j.status, "done"); assert.equal(j.email, "b…@example.ch");
r = await freeReq("3.3.3.3", { text: "x", lang: "en" });
assert.equal(r.status, 503, "daily budget cap reached");
assert.ok(models.every((m) => m === "claude-haiku-5-5"), "free checks use Haiku");
r = await worker.fetch(new Request("https://ai.site.test/checkout", { method: "POST", body: "{}", headers: { Origin: "https://site.test" } }), envFree, ctx);
assert.equal(r.status, 403, "payment off in free mode");
claudeFails = 1;
envFree.FREE_DAILY_CAP = "100";
r = await freeReq("4.4.4.4", { text: "x", lang: "en" });
assert.equal(r.status, 500);
{
  const day = new Date().toISOString().slice(0, 10);
  const keys = [...kv.keys()].filter((k) => k.startsWith(`free:${day}:`) && !k.endsWith(":all"));
  assert.ok(keys.every((k) => !/\d+\.\d+\.\d+\.\d+/.test(k)), "no plain IP addresses stored");
  assert.ok(keys.some((k) => kv.get(k) === "0"), "failed free check not counted");
}
claudeFails = 0;
console.log("OK: free mode – daily limit, budget cap, payment off, Haiku, hashed IPs");
// 8. Turnstile: with a secret set, requests without a valid token are refused
{
  const envT = { ...envFree, TURNSTILE_SECRET: "s" };
  const prev = globalThis.fetch;
  globalThis.fetch = async (url, opt) => (String(url).includes("turnstile") ? new Response(JSON.stringify({ success: false })) : prev(url, opt));
  const rq = (body) => worker.fetch(new Request("https://ai.site.test/free", { method: "POST", body: JSON.stringify(body), headers: { Origin: "https://site.test", "CF-Connecting-IP": "9.9.9.9" } }), envT, ctx);
  assert.equal((await rq({ text: "x", lang: "en" })).status, 403, "no token refused");
  assert.equal((await rq({ text: "x", lang: "en", turnstile: "bad" })).status, 403, "bad token refused");
  globalThis.fetch = prev;
  console.log("OK: Turnstile bot check");
}
// 9. link check: Web Risk + domain age, only links are sent
{
  const envL = { ...envFree, WEBRISK_API_KEY: "k" };
  const prev = globalThis.fetch;
  const seen = [];
  globalThis.fetch = async (url, opt) => {
    url = String(url); seen.push(url);
    if (url.startsWith("https://webrisk.googleapis.com/")) return new Response(JSON.stringify(url.includes("evil") ? { threat: { threatTypes: ["SOCIAL_ENGINEERING"] } } : {}));
    if (url === "https://data.iana.org/rdap/dns.json") return new Response(JSON.stringify({ services: [[["ch", "li"], ["https://rdap.nic.ch/"]], [["com"], ["https://rdap.verisign.com/com/v1/"]]] }));
    if (url.startsWith("https://rdap.verisign.com/com/v1/domain/evil-post.com")) return new Response(JSON.stringify({ events: [{ eventAction: "registration", eventDate: new Date(Date.now() - 3 * 86400000).toISOString() }] }));
    if (url.startsWith("https://rdap.nic.ch/domain/post.ch")) return new Response(JSON.stringify({ events: [{ eventAction: "registration", eventDate: "1996-01-01T00:00:00Z" }] }));
    return prev(url, opt);
  };
  const res = await (await worker.fetch(new Request("https://ai.site.test/links", { method: "POST", body: JSON.stringify({ urls: ["https://login.evil-post.com/x", "post.ch", "not a url"] }), headers: { Origin: "https://site.test", "CF-Connecting-IP": "8.8.8.8" } }), envL, ctx)).json();
  assert.equal(res.links.length, 2);
  assert.deepEqual(res.links[0].threats, ["SOCIAL_ENGINEERING"]);
  assert.ok(res.links[0].age_days <= 3, "new domain detected");
  assert.equal(res.links[0].domain, "evil-post.com");
  assert.deepEqual(res.links[1].threats, []);
  assert.ok(res.links[1].age_days > 10000, "old domain");
  globalThis.fetch = prev;
  console.log("OK: link check (Web Risk + domain age)");
}
// 10. feedback: stored without text, aggregated
{
  const fb = (b) => worker.fetch(new Request("https://ai.site.test/feedback", { method: "POST", body: JSON.stringify(b), headers: { Origin: "https://site.test", "CF-Connecting-IP": "7.7.7.7" } }), envFree, ctx);
  assert.equal((await fb({ answer: "scam", level: "none", keys: ["urgency", "<bad>"], text: "secret" })).status, 200);
  assert.equal((await fb({ answer: "legit", level: "high", keys: ["urgency"] })).status, 200);
  assert.equal((await fb({ answer: "maybe", level: "high" })).status, 400);
  assert.ok(![...kv.values()].some((v) => String(v).includes("secret")), "feedback never stores text");
  const st = await (await worker.fetch(new Request("https://ai.site.test/feedback/stats"), envFree, ctx)).json();
  assert.equal(st.total, 2); assert.equal(st.missed, 1); assert.equal(st.false_alarms, 1);
  assert.deepEqual(st.by_rule.urgency, { scam: 1, legit: 1 });
  console.log("OK: feedback");
}
// 11. admin page: closed without a valid Cloudflare Access token
{
  const { generateKeyPairSync, createSign } = await import("node:crypto");
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: "jwk" }), kid: "k1", alg: "RS256" };
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const mk = (claims) => { const h = b64({ alg: "RS256", kid: "k1" }), b = b64(claims); const s = createSign("RSA-SHA256").update(h + "." + b).sign(privateKey).toString("base64url"); return h + "." + b + "." + s; };
  const prev = globalThis.fetch;
  globalThis.fetch = async (url, opt) => {
    if (url === "https://team.cloudflareaccess.com/cdn-cgi/access/certs") return Response.json({ keys: [jwk] });
    if (url === "https://cyber-warning.ch/data/incidents.de.json") return Response.json({ items: [{ date: "2099-01-01", country: "CH" }, { date: "2020-01-01", country: "DE" }] });
    if (url === "https://cyber-warning.ch/data/meta.json") return Response.json({ updated: "2026-12-24T08:00:00Z" });
    return prev(url, opt);
  };
  const envA = { ...env, ACCESS_TEAM: "team.cloudflareaccess.com", ACCESS_AUD: "aud1", ADMIN_EMAILS: "boss@x.ch" };
  const now = Math.floor(Date.now() / 1000);
  const good = { iss: "https://team.cloudflareaccess.com", aud: ["aud1"], email: "boss@x.ch", exp: now + 600 };
  const ad = (path, tok, e = envA) => worker.fetch(new Request("https://ai.site.test" + path, { headers: tok ? { "Cf-Access-Jwt-Assertion": tok } : {} }), e, ctx);
  assert.equal((await ad("/admin")).status, 403, "no token");
  assert.equal((await ad("/admin", mk({ ...good, email: "other@x.ch" }))).status, 403, "wrong e-mail");
  assert.equal((await ad("/admin", mk({ ...good, aud: ["x"] }))).status, 403, "wrong audience");
  assert.equal((await ad("/admin", mk({ ...good, exp: now - 5 }))).status, 403, "expired");
  assert.equal((await ad("/admin", mk(good).slice(0, -4) + "AAAA")).status, 403, "bad signature");
  assert.equal((await ad("/admin", mk(good), env)).status, 403, "closed when Access not configured");
  const ok = await ad("/admin", mk(good));
  assert.equal(ok.status, 200); assert.ok((await ok.text()).includes("Statistik"));
  const d = await (await ad("/admin/data?fresh=1", mk(good))).json();
  assert.ok(d.data.off, "cloudflare not configured");
  assert.ok((await (await ad("/admin/data?src=google", mk(good))).json()).data.off);
  const o = (await (await ad("/admin/data?src=own&fresh=1", mk(good))).json()).data;
  assert.equal(o.site.total, 2); assert.equal(o.site.ch, 1); assert.equal(o.ai.length, 30);
  assert.equal((await ad("/admin/data?src=own")).status, 403, "data closed without token");
  await flush();
  globalThis.fetch = prev;
  console.log("OK: admin access check");
}
console.log("OK: worker flow – checkout, webhook, polling fallback, codes, refund, escaping");
