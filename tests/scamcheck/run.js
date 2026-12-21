// Runs the scam checker against known scam and genuine messages.
// Fails (exit code 1) if detection drops below the thresholds, so a bad rule change can't go live.
// Usage: node tests/scamcheck/run.js [--verbose]
const fs = require("fs");
const path = require("path");
const C = require("../../site/assets/scamcore.js");
const brands = C.prepBrands(JSON.parse(fs.readFileSync(path.join(__dirname, "../../content/brands.json"), "utf8")).items);

const MIN_DETECT = 0.9;      // share of scams rated "mid" or "high"
const MIN_HIGH = 0.7;        // share of scams rated "high"
const MAX_FALSE_HIGH = 0.02; // share of genuine messages rated "high"
const MAX_FALSE_MID = 0.1;   // share of genuine messages rated "mid" or "high"

function load(file) {
  return fs.readFileSync(path.join(__dirname, file), "utf8").split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#")).map((l) => {
    const o = { sender: "", country: "CH" };
    while (/^(sender|country)=[^|]*\|/.test(l)) {
      const m = l.match(/^(sender|country)=([^|]*)\|/);
      o[m[1]] = m[2];
      l = l.slice(m[0].length);
    }
    o.text = l;
    return o;
  });
}
const run = (list) => list.map((m) => Object.assign(m, { r: C.analyze(m.text, { _prepped: brands, sender: m.sender, country: m.country }) }));
const scam = run(load("scam.txt"));
const real = run(load("genuine.txt"));
const share = (l, f) => l.filter(f).length / l.length;
const detect = share(scam, (m) => m.r.level === "high" || m.r.level === "mid");
const high = share(scam, (m) => m.r.level === "high");
const fHigh = share(real, (m) => m.r.level === "high");
const fMid = share(real, (m) => m.r.level === "high" || m.r.level === "mid");
const pct = (x) => (x * 100).toFixed(1) + "%";
const verbose = process.argv.includes("--verbose");
const why = (r) => [...r.signals.map((s) => s.key), ...r.links.flatMap((l) => l.issues.map((i) => i.k)), ...r.sender.issues.map((i) => i.k)].join(",");
if (verbose) {
  scam.filter((m) => m.r.level === "low" || m.r.level === "none").forEach((m) => console.log("MISSED", m.r.level, m.r.score, why(m.r), "|", m.text));
  real.filter((m) => m.r.level === "high" || m.r.level === "mid").forEach((m) => console.log("FALSE ", m.r.level, m.r.score, why(m.r), "|", m.text));
}
console.log(`Scam messages: ${scam.length} – flagged ${pct(detect)} (high risk ${pct(high)})`);
console.log(`Genuine messages: ${real.length} – wrongly flagged ${pct(fMid)} (wrongly high ${pct(fHigh)})`);
const ok = detect >= MIN_DETECT && high >= MIN_HIGH && fHigh <= MAX_FALSE_HIGH && fMid <= MAX_FALSE_MID;
console.log(ok ? "OK: scam checker meets the quality thresholds" : "FAIL: scam checker is below the quality thresholds");
process.exit(ok ? 0 : 1);
