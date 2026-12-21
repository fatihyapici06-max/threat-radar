// Scam message analysis engine. Runs in the browser (window.ScamCore) and in Node for the test set.
// Nothing here sends data anywhere.
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.ScamCore = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  // ---------- wording patterns (en, de, fr, it, es) ----------
  // w = weight. Each pattern counts once, however often it appears.
  const P = {
    urgency: { w: 1, re: /\b(today|immediately|urgent(ly)?|within (24|48) ?(hours|h)|last (warning|reminder|chance)|final (notice|reminder|warning)|expires? (today|soon|in)|act now|heute( noch)?|sofort|dringend|innert \d+|innerhalb von (24|48)|letzte (mahnung|warnung|erinnerung)|läuft (heute )?ab|frist|aujourd'hui|immédiatement|urgent|sous (24|48) ?h|dernier (avis|rappel)|expire|oggi stesso|subito|urgente|entro (24|48) ?ore|ultimo (avviso|sollecito)|scade|hoy mismo|inmediatamente|en (24|48) horas|último aviso|caduca)\b/gi },
    generic: { w: 1, re: /^\s*(dear (customer|user|client|member|sir|madam|account holder)|hello (customer|user|client)|sehr geehrte[rs]? (kunde|kundin|nutzer|kundschaft)|liebe[rs]? (kunde|kundin)|cher client|chère cliente|madame, monsieur|gentile cliente|caro cliente|estimado cliente|querido cliente)/gim },
    threat: { w: 1, re: /(suspend|\bblock(ed)?\b|deactivat|\blocked\b|\bclosed?\b (permanently|your account)|legal action|gesperrt|sperrung|deaktiviert|eingeschränkt|suspendu|bloqué|désactivé|sospes|bloccat|disattivat|suspendid|bloquead|desactivad)/gi },
    prize: { w: 1, re: /(\byou('ve| have)? won\b|winner|\bprize\b|compensation|cashback|gift for you|gewonnen|\bgewinn(er|spiel)?\b|entschädigung|gagné|gagnant|indemnisation|\bvinto\b|vincitore|\bpremio\b|indennizzo|ganado|ganador|compensación)/gi },
    parcel: { w: 0.5, re: /(parcel|package|delivery|shipment|courier|\bpaket|sendung|lieferung|zustellung|\bcolis\b|livraison|\bpacco\b|consegna|spedizione|paquete|envío|entrega)/gi },
    pay: { w: 1, re: /(\bfee\b|customs|redelivery|small payment|outstanding (amount|balance|payment)|gebühr|\bzoll(gebühr)?\b|nachgebühr|offener betrag|\bfrais\b|douane|montant (dû|impayé)|\btassa\b|dogana|importo (dovuto|insoluto)|tarifa|aduana|importe pendiente)|\b(chf|eur|usd|gbp|aud|€|\$|£)\s?\d{1,2}[.,]\d{2}\b|\b\d{1,2}[.,]\d{2}\s?(chf|eur|€|\$|£)/gi },
    card: { w: 2, re: /(card (number|details)|credit card|debit card|\bcvv\b|\bcvc\b|security code on|\biban\b|bank (details|account number)|kreditkarte|kartennummer|kartendaten|bankdaten|bankverbindung|carte bancaire|numéro de carte|coordonnées bancaires|carta di credito|dati (della carta|bancari)|número de (la )?tarjeta|datos bancarios)/gi },
    password: { w: 1, re: /(\blog ?in\b|sign in|verify your|confirm your|update your (account|details|information|data|payment)|\bpassword\b|anmelden|einloggen|verifizieren|bestätigen sie|aktualisieren sie|passwort|connectez|vérifiez|confirmez|mettez à jour|mot de passe|accedi|verifica (il|i tuoi|la tua)|conferma i|aggiorna i|inicia sesión|verifica tu|confirma tu|actualiza tus|contraseña)/gi },
    code: { w: 3, re: /\b(send|share|give|tell|provide|reply with|forward|enter|confirm|type|read (out|me)|mitteilen|senden|schicken|geben|nennen|weiterleiten|eingeben|bestätigen|envoyez|envoyer|communiquez|donnez|transmettez|saisissez|indiquez|inviate|inviare|comunicate|comunicaci|fornite|inserite|inserisci|invia|envía|envíe|enviar|envíanos|comparte|facilita|introduce|dinos)\b[^.\n]{0,40}\b(code|codes|codice|código|otp|tan|pin|passcode|bestätigungscode|einmalcode|sms[- ]code)\b|\b(code|codice|código)\b[^.\n]{0,25}\b(we|i) (just )?(sent|texted)|\b(code|codice|código)\b[^.\n]{0,25}(que te (hemos )?enviado|che ti abbiamo inviato|den wir (ihnen|dir) (gesendet|geschickt)|que nous vous avons envoyé)/gi },
    crypto: { w: 2, re: /(bitcoin|crypto|\bbtc\b|\busdt\b|gift ?cards?|itunes card|google play card|geschenkkarten?|paysafecard|carte cadeau|carta regalo|tarjeta regalo|western union|moneygram)/gi },
    contact: { w: 1, re: /(call (us|this number|now|back)|text (us|back)|reply (yes|y|1)\b|(message|write|contact|text) (us |me )?(on|via) (whatsapp|telegram)|schreiben sie uns (auf|per) whatsapp|écrivez-nous sur whatsapp|scrivici su whatsapp|contacta (por|vía) whatsapp|rufen sie (uns|diese nummer)|antworten sie mit|appelez|répondez|chiamate|rispondi|llama al|responde)/gi },
    hi_mum: { w: 3, re: /((this is|it'?s) my new number|new number,? (save|please|this is)|my (phone|old phone) (broke|is broken|fell|got stolen)|meine neue (handy)?nummer|das ist meine neue|mein handy (ist )?(kaputt|gestohlen|ins wasser)|mon nouveau numéro|mon (téléphone|portable) est (cassé|tombé)|mio nuovo numero|mi si è rotto il telefono|mi nuevo número|se me rompió el (móvil|celular|teléfono))/gi },
    tax_refund: { w: 1.5, re: /(tax (refund|rebate)|refund of (your )?tax|you are (eligible|entitled) (for|to) a refund|steuer(rück)?erstattung|erstattungsanspruch|rückerstattung|remboursement( d'impôt| fiscal)?|trop[- ]perçu|rimborso( fiscale| irpef| delle tasse)?|devolución (de la renta|de impuestos|fiscal)|reembolso)/gi },
    toll_fine: { w: 1.5, re: /(unpaid tolls?|toll (balance|charges?|violation|notice)|parking (fine|ticket|penalty)|traffic (fine|violation)|speeding (fine|ticket)|parkbusse|bu(ss|ß)geld|ordnungsbusse|maut(gebühr)?|amende|avis de contravention|péage impayé|\bmulta\b|contravvenzione|pedaggio|peaje)/gi },
    qr: { w: 1.5, re: /(scan (the|this) (qr|code)|qr[- ]?code (scannen|scanner|scansiona|escanea)|scannen sie den (qr|code)|scannez le (qr|code)|scansiona il (qr|codice)|escanea el (qr|código))/gi },
    job_task: { w: 3, re: /((part[- ]time|remote|home[- ]?office|online) (job|work|position) .{0,60}(earn|salary|\$|€|£|chf)|earn (up to )?(\$|€|£|chf)?\s?\d+[^.\n]{0,25}(per|a|each) (day|hour|task)|daily (income|salary|commission)|(like|rate|review) (videos|products|hotels|apps)[^.\n]{0,40}(earn|commission|paid)|nebenjob|von zu hause (aus )?arbeiten|verdienen sie (bis zu )?\d|travail à domicile|gagnez (jusqu'à )?\d|lavoro (part[- ]time|da casa)|guadagna (fino a )?\d|trabajo (desde casa|a tiempo parcial)|gana (hasta )?\d)/gi },
    payapp: { w: 1.5, re: /((accept|receive|confirm|claim) (the |your )?(payment|money|transfer) (via|with|through|in|on) (twint|bizum|paypal|revolut)|twint[^.\n]{0,40}(bestätigen|annehmen|empfangen|freigeben|accept|confirm)|(bestätigen|annehmen|freigeben)[^.\n]{0,30}twint|bizum[^.\n]{0,40}(aceptar|aceptes|confirmar|recibir)|send (me )?(money|the money|a payment|€|\$|£)|can you (pay|transfer|send) (it|this|me)|schick(en sie)? mir (geld|\d)|kannst du (mir )?(das )?(geld )?(überweisen|zahlen)|envoie[- ]moi (de l'argent|\d)|peux-tu (payer|virer)|mandami (dei soldi|\d)|puoi (pagare|fare un bonifico)|envíame (dinero|\d)|puedes (pagar|hacer una transferencia))/gi },
    remote: { w: 3, re: /(anydesk|teamviewer|quick ?support|rustdesk|ultraviewer|remote access|install (this|the) app to (secure|protect)|fernzugriff|fernwartung|accès à distance|prise en main à distance|accesso remoto|acceso remoto)/gi },
    invest: { w: 2, re: /(guaranteed (returns?|profits?|income)|risk[- ]free (investment|profit|returns?)|double your (money|investment)|garantierte (rendite|gewinne)|risikolose (anlage|rendite)|rendement garanti|sans (aucun )?risque|rendimento garantito|senza rischi|rentabilidad garantizada|sin riesgo)/gi },
    callback: { w: 2, re: /(if (this|it) (wasn'?t|was not) you|(call|phone|ring|contact) (us|our team|this number|the number below|now|immediately)?|llame al|llama al|appelez(-nous)?( au)?|rufen sie (uns )?(unter|an)?|chiamate|chiama il)[^.\n]{0,25}(\+|00)?\d[\d\s().\/-]{7,}\d/gi },
    secret: { w: 3, re: /\b(reply with|send (us|me)|tell (us|me)|give (us|me)|enter|share|confirm|provide|antworten sie mit|senden sie uns|nennen sie|geben sie|envoyez-nous|communiquez|indiquez|inviateci|comunicateci|inserisci|envíanos|dinos|introduce)\b[^.\n]{0,30}\b(password|passwort|mot de passe|contraseña|recovery phrase|seed phrase|secret phrase|\d{2}[- ]word|wiederherstellungsphrase|phrase de récupération|frase di recupero|frase de recuperación)\b/gi },
    secrecy: { w: 1.5, re: /((don'?t|do not) tell (anyone|your bank|the bank)|keep (this|it) (secret|confidential|between us)|sagen sie (das )?niemandem|niemandem (davon )?erzählen|n'en parlez à personne|non dirlo a nessuno|no se lo digas a nadie)/gi },
  };
  // A one-time code message that says "never share this code" is normal; don't flag the code request then.
  const NEG_BEFORE = /\b(never|don'?t|do not|nie|niemals|jamais|mai|non|nunca|no)\b[^.!\n]{0,20}$/i;
  const NEG_AFTER = /^[^.!\n]{0,25}\b(niemals|nie|jamais|mai)\b/i;

  // ---------- links ----------
  const SHORT = new Set(["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "s.id", "t.ly", "rebrand.ly", "buff.ly", "bitly.com", "short.io", "tiny.one", "v.gd", "qrco.de", "l.ead.me", "linktr.ee", "u.to", "clck.ru"]);
  const RISKY_TLD = new Set(["top", "xyz", "icu", "cyou", "sbs", "cfd", "click", "lol", "buzz", "rest", "bond", "vip", "cc", "su", "tk", "ml", "ga", "cf", "gq", "pw", "work", "fit", "mom", "beauty", "hair", "skin", "quest", "monster", "zip", "mov", "support", "help", "live", "shop", "online", "site", "website", "store", "info", "today", "win", "loan", "date", "cam", "best", "life", "world", "pics", "boats", "autos", "yachts", "makeup", "homes"]);
  const SUFFIX2 = new Set(["co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "com.au", "net.au", "org.au", "gov.au", "edu.au", "co.nz", "govt.nz", "co.jp", "ne.jp", "or.jp", "com.br", "com.ar", "com.mx", "co.za", "com.tr", "co.in", "gv.at", "co.at", "or.at", "com.sg", "com.hk", "co.kr", "gob.es", "gouv.fr", "gov.it", "com.es", "com.cn", "com.tw", "gov.sg"]);
  const BARE_TLD = "com|net|org|info|biz|ch|de|at|fr|it|es|uk|nl|be|lu|li|eu|us|ca|au|nz|io|co|me|app|dev|link|click|shop|online|site|store|top|xyz|icu|cfd|sbs|rest|bond|vip|cc|live|support|help|cyou|buzz|lol|ru|cn|tk|pw|work|fit|today|win|mobi|tv|ly|gl|gd|to|ws|zip|mov|life|world|best|cam|quest";
  const URL_RE = new RegExp("(?:https?:\\/\\/|www\\.)[^\\s<>\"'()\\[\\]{}]+|(?<![\\p{L}\\p{N}@.\\/-])(?:[\\p{L}\\p{N}](?:[\\p{L}\\p{N}-]{0,61}[\\p{L}\\p{N}])?\\.)+(?:" + BARE_TLD + "|xn--[a-z0-9-]+)(?![\\p{L}\\p{N}])(?:\\/[^\\s<>\"'()\\[\\]{}]*)?", "giu");
  const EMAIL_RE = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,24}/gi;
  const FREEMAIL = new Set(["gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "hotmail.ch", "hotmail.de", "hotmail.fr", "hotmail.it", "hotmail.es", "live.com", "yahoo.com", "yahoo.de", "yahoo.fr", "yahoo.it", "yahoo.es", "ymail.com", "aol.com", "gmx.ch", "gmx.de", "gmx.net", "gmx.at", "web.de", "icloud.com", "me.com", "mail.com", "proton.me", "protonmail.com", "bluewin.ch", "orange.fr", "free.fr", "libero.it", "virgilio.it", "t-online.de", "mail.ru", "yandex.com", "zoho.com", "tutanota.com", "seznam.cz", "wp.pl", "qq.com", "163.com"]);
  // Words scammers glue onto brand names: "paypal-secure", "galaxuskunden", "post-ch-delivery".
  const GLUE = /^(secure|security|login|log|signin|verify|verification|support|service|services|help|helpdesk|account|accounts|update|pay|payment|delivery|deliver|track|tracking|parcel|my|online|web|app|id|kunden|kunde|client|clients|cliente|clienti|info|center|centre|portal|team|official|ch|de|fr|it|es|uk|us|au|eu|check|confirm|auth|mail|post|refund|bonus|gift|promo|claim)+$/;

  const normHomo = (s) => s.toLowerCase().replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e").replace(/4/g, "a").replace(/5/g, "s").replace(/7/g, "t").replace(/8/g, "b").replace(/rn/g, "m").replace(/vv/g, "w").replace(/-/g, "");
  function lev(a, b) {
    if (Math.abs(a.length - b.length) > 1) return 2;
    const d = Array.from({ length: a.length + 1 }, (_, i) => [i]);
    for (let j = 1; j <= b.length; j++) d[0][j] = j;
    for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++)
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    return d[a.length][b.length];
  }
  function registrable(host) {
    if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) return host;
    const p = host.split(".");
    if (p.length <= 2) return host;
    const last2 = p.slice(-2).join(".");
    return SUFFIX2.has(last2) ? p.slice(-3).join(".") : last2;
  }
  const isUnder = (host, dom) => host === dom || host.endsWith("." + dom);

  function parseLink(raw) {
    let s = raw.replace(/[.,;:!?…»"')\]]+$/, "");
    let scheme = (s.match(/^https?:\/\//i) || [""])[0].toLowerCase();
    let rest = s.slice(scheme.length);
    let auth = rest.split(/[/?#]/)[0];
    const at = auth.includes("@");
    if (at) auth = auth.slice(auth.lastIndexOf("@") + 1);
    const host = auth.replace(/:\d+$/, "").toLowerCase().replace(/\.$/, "");
    return { text: s, scheme, host, domain: registrable(host), at };
  }

  function prepBrands(brands) {
    return (brands || []).map((b) => {
      const names = (b.names || [b.brand]).map((n) => {
        const cs = n.length <= 5 && n === n.toUpperCase() && /[A-Z]/.test(n);
        const esc = n.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        return new RegExp("(?<![\\p{L}\\p{N}])" + esc + "(?![\\p{L}\\p{N}])", cs ? "gu" : "giu");
      });
      const labels = (b.domains || []).map((d) => {
        const r = registrable(d);
        return r.split(".")[0];
      }).filter((l) => l.length >= 5 && !["admin", "office", "posta"].includes(l));
      return Object.assign({}, b, { _re: names, _labels: [...new Set(labels)] });
    });
  }

  function officialFor(host, brands) {
    return brands.find((b) => (b.domains || []).some((d) => isUnder(host, d))) || null;
  }

  // Does this host imitate a brand's domain? Returns the brand or null.
  function lookalike(host, brands) {
    const dom = registrable(host);
    const label = dom.split(".")[0];
    const nl = normHomo(label);
    const tokens = label.split(/[-_.]+/).filter(Boolean);
    for (const b of brands) {
      if ((b.domains || []).some((d) => isUnder(host, d))) continue;
      // subdomain trick: paypal.com.secure-check.top
      if ((b.domains || []).some((d) => host.includes(d + "."))) return b;
      for (const L of b._labels) {
        if (nl === L && label !== L) return b;               // paypa1 -> paypal
        if (label.length >= 5 && lev(nl, L) === 1 && L.length >= 6) return b;  // gaIaxus / galaxsu
        for (const t of tokens.concat([label.replace(/-/g, "")])) {
          const nt = normHomo(t);
          if (nt === L && tokens.length > 1) return b;       // post-ch-delivery style with brand token
          if (nt.startsWith(L) && GLUE.test(nt.slice(L.length))) return b;
          if (nt.endsWith(L) && GLUE.test(nt.slice(0, nt.length - L.length))) return b;
        }
      }
      // brand label hidden in a subdomain of an unrelated domain: galaxus.delivery-check.com
      const sub = host.slice(0, Math.max(0, host.length - dom.length - 1));
      if (sub && b._labels.some((L) => sub.split(/[.-]/).some((x) => normHomo(x) === L))) return b;
    }
    return null;
  }

  function extractLinks(text) {
    const masked = text.replace(EMAIL_RE, (m) => " ".repeat(m.length));
    const out = [];
    for (const m of masked.matchAll(URL_RE)) {
      const raw = m[0];
      if (/^\d+(\.\d+)+$/.test(raw.replace(/\/.*$/, "")) && !/^https?:/i.test(raw)) continue; // plain numbers like 12.50
      const L = parseLink(raw);
      if (!L.host || !L.host.includes(".")) continue;
      L.range = [m.index, m.index + L.text.length];
      out.push(L);
    }
    return out;
  }

  const CC = { "41": "CH", "49": "DE", "43": "AT", "33": "FR", "39": "IT", "34": "ES", "44": "GB", "353": "IE", "31": "NL", "32": "BE", "352": "LU", "423": "LI", "1": "US", "61": "AU", "64": "NZ", "351": "PT", "46": "SE", "47": "NO", "45": "DK", "358": "FI", "48": "PL", "420": "CZ", "81": "JP", "65": "SG", "91": "IN", "62": "ID", "63": "PH", "234": "NG", "92": "PK", "84": "VN", "855": "KH", "7": "RU", "380": "UA", "90": "TR", "212": "MA", "216": "TN", "86": "CN" };
  function phoneCountry(s) {
    const d = s.replace(/[^\d+]/g, "").replace(/^00/, "+");
    if (!d.startsWith("+")) return null;
    const n = d.slice(1);
    for (const len of [3, 2, 1]) if (CC[n.slice(0, len)]) return CC[n.slice(0, len)];
    return "??";
  }

  // ---------- main ----------
  // opt: { brands: [...] (from brands.json), sender: "string", country: "CH" }
  function analyze(text, opt) {
    opt = opt || {};
    const brands = opt._prepped || prepBrands(opt.brands);
    text = String(text || "");
    const signals = [];
    for (const k of Object.keys(P)) {
      const ranges = [];
      for (const m of text.matchAll(P[k].re)) {
        if (k === "code" || k === "secret") {
          const before = text.slice(Math.max(0, m.index - 30), m.index + Math.min(m[0].length, 12));
          const after = text.slice(m.index + m[0].length, m.index + m[0].length + 30);
          if (NEG_BEFORE.test(text.slice(Math.max(0, m.index - 30), m.index)) || NEG_BEFORE.test(before) || NEG_AFTER.test(after)) continue;
        }
        ranges.push([m.index, m.index + m[0].length]);
      }
      if (ranges.length) signals.push({ key: k, w: P[k].w, ranges });
    }

    // brands mentioned
    const mentioned = [];
    for (const b of brands) {
      const ranges = [];
      b._re.forEach((re) => { for (const m of text.matchAll(re)) ranges.push([m.index, m.index + m[0].length]); });
      if (ranges.length) mentioned.push({ b, ranges });
    }

    // links
    const links = extractLinks(text).map((L) => {
      const issues = [];
      const off = officialFor(L.host, brands);
      if (SHORT.has(L.domain) || SHORT.has(L.host)) issues.push({ k: "short", w: 2 });
      if (/^\d+\.\d+\.\d+\.\d+$/.test(L.host)) issues.push({ k: "ip", w: 2 });
      if (L.at) issues.push({ k: "at", w: 2 });
      if (/[^\x00-\x7f]/.test(L.host) || /(^|\.)xn--/.test(L.host)) issues.push({ k: "idn", w: 2 });
      const tld = L.host.split(".").pop();
      if (!off && RISKY_TLD.has(tld)) issues.push({ k: "risky_tld", w: 1.5, tld });
      const la = off ? null : lookalike(L.host, brands);
      if (la) issues.push({ k: "lookalike", w: 3, brand: la.brand });
      if (!off && !la && !SHORT.has(L.domain)) {
        const claim = mentioned.find((x) => (x.b.domains || []).length);
        if (claim) issues.push({ k: "mismatch", w: 3, brand: claim.b.brand });
      }
      if (L.host.split(".").length > 4 && !off) issues.push({ k: "deep", w: 1 });
      if (L.scheme === "http://" && !off) issues.push({ k: "http", w: 0.5 });
      return Object.assign(L, { issues, official: off ? off.brand : null });
    });

    // sender
    const sender = { raw: (opt.sender || "").trim(), issues: [], official: null };
    if (sender.raw) {
      const em = sender.raw.match(/[a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,24})/i);
      if (em) {
        const host = em[1].toLowerCase();
        sender.domain = host;
        const off = officialFor(host, brands);
        const la = off ? null : lookalike(host, brands);
        const nameClaim = brands.find((b) => b._re.some((re) => { re.lastIndex = 0; return re.test(sender.raw.replace(em[0], "")); }));
        const claim = (mentioned[0] && mentioned[0].b) || nameClaim;
        const free = FREEMAIL.has(registrable(host));
        if (free && claim && !(claim.domains || []).some((d) => isUnder(host, d))) sender.issues.push({ k: "sender_free", w: 3, brand: claim.brand });
        else if (off && !free) sender.official = off.brand;
        else if (off) { /* free mail address of the brand itself, e.g. a gmail.com sender for Google: neutral */ }
        else if (la) sender.issues.push({ k: "sender_lookalike", w: 3, brand: la.brand });
        else if (FREEMAIL.has(registrable(host)) && claim) sender.issues.push({ k: "sender_free", w: 3, brand: claim.brand });
        else if (claim && (claim.domains || []).length) sender.issues.push({ k: "sender_mismatch", w: 2, brand: claim.brand });
      } else if (/\d{6,}/.test(sender.raw.replace(/\D/g, ""))) {
        const c = phoneCountry(sender.raw);
        if (c && opt.country && c !== opt.country) sender.issues.push({ k: "foreign_number", w: 1.5, cc: c });
      }
    }

    // score
    const has = (k) => signals.some((s) => s.key === k);
    let score = 0;
    signals.forEach((s) => {
      let w = s.w;
      if (links.length && (s.key === "password" || s.key === "pay")) w += 1;
      if (s.key === "contact" && has("callback")) w = 0;    // same sentence, count once
      score += w;
    });
    const linkIssueMax = {};
    links.forEach((L) => L.issues.forEach((i) => { linkIssueMax[i.k] = Math.max(linkIssueMax[i.k] || 0, i.w); }));
    Object.values(linkIssueMax).forEach((w) => (score += w));
    const unofficial = links.filter((L) => !L.official);
    if (unofficial.length) score += 1;                         // asks you to click a link
    sender.issues.forEach((i) => (score += i.w));
    const positives = [];
    if (links.length && !unofficial.length) { positives.push({ k: "official_links", brand: links[0].official }); score -= 2; }
    if (sender.official) { positives.push({ k: "sender_official", brand: sender.official }); score -= 1; }
    score = Math.max(0, Math.round(score * 10) / 10);

    const strong = has("code") || has("secret") || has("remote") || has("hi_mum") || (has("card") && unofficial.length) ||
      linkIssueMax.lookalike || linkIssueMax.at || linkIssueMax.idn ||
      sender.issues.some((i) => i.k === "sender_lookalike" || i.k === "sender_free") ||
      (linkIssueMax.mismatch && (has("password") || has("card") || has("pay") || has("threat") || has("urgency")));
    const level = strong || score >= 5 ? "high" : score >= 2.5 ? "mid" : score >= 1 ? "low" : "none";

    return { level, score, signals, links, mentioned: mentioned.map((x) => ({ brand: x.b.brand, ranges: x.ranges, domains: x.b.domains })), sender, positives };
  }

  // Which logged scam alerts does this message resemble?
  const STOP = new Set("this that with your from have will been they their there what when where which about into than then them these those also just only very more most some such like http https www dear hello hallo bonjour ciao hola please bitte merci grazie gracias customer kunde client cliente message nachricht".split(" "));
  const toks = (s) => new Set((String(s).toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").match(/[a-z]{4,}/g) || []).filter((w) => !STOP.has(w)));
  function matchAlerts(text, result, scams) {
    const T = toks(text);
    const brandNames = result.mentioned.map((m) => m.brand.toLowerCase());
    const low = text.toLowerCase();
    return (scams || []).map((s) => {
      const imp = (s.impersonates || "").toLowerCase();
      const brandHit = imp && (brandNames.some((b) => imp.includes(b) || b.includes(imp)) || imp.split(/[\s/]+/).some((w) => w.length >= 4 && new RegExp("\\b" + w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "\\b").test(low)));
      const S = toks([s.title, s.looks_like, s.channel].join(" "));
      let overlap = 0;
      T.forEach((w) => { if (S.has(w)) overlap++; });
      return { s, brandHit, overlap, score: (brandHit ? 3 : 0) + overlap };
    }).filter((x) => x.brandHit && (x.overlap >= 1 || result.level !== "none")).sort((a, b) => b.score - a.score).slice(0, 2).map((x) => x.s);
  }

  return { analyze, matchAlerts, prepBrands, extractLinks, registrable, lookalike, weights: Object.fromEntries(Object.entries(P).map(([k, v]) => [k, v.w])) };
});
