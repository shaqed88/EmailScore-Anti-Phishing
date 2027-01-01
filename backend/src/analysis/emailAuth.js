// src/analysis/emailAuth.js
// Reads the Authentication-Results header (RFC 8601) that the receiving mail server adds
// and turns SPF / DKIM / DMARC results into risk indicators.
//
// Only a header written by our own mail server is trusted: a sender can put a forged
// "Authentication-Results: ... dmarc=pass" in the message, so other authserv-ids are ignored.

const { domainOf, extractEmail } = require("../utils/text");

const KNOWN = new Set(["pass", "fail", "softfail", "neutral", "none", "temperror", "permerror", "policy"]);
const MAX_HEADER_CHARS = 10000;
// Two-label public suffixes we care about (not the full Public Suffix List)
const TWO_LABEL_SUFFIXES = new Set([
  "co.il", "org.il", "ac.il", "gov.il", "net.il", "muni.il", "k12.il", "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "co.jp", "com.br"
]);

function trustedServer() {
  return String(process.env.TRUSTED_AUTHSERV || "mx.google.com").toLowerCase();
}

// Removes (nested) comments, leaving quoted strings as they are
function stripComments(s) {
  let out = "", depth = 0, quoted = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === "\\" && (quoted || depth)) { if (!depth) out += c + (s[i + 1] || ""); i++; continue; }
    if (c === '"' && !depth) quoted = !quoted;
    if (!quoted && c === "(") { depth++; continue; }
    if (!quoted && c === ")" && depth) { depth--; if (!depth) out += " "; continue; }
    if (!depth) out += c;
  }
  return out;
}

function organizationalDomain(host) {
  const labels = String(host || "").toLowerCase().replace(/\.$/, "").split(".").filter(Boolean);
  const keep = TWO_LABEL_SUFFIXES.has(labels.slice(-2).join(".")) ? 3 : 2;
  return labels.slice(-keep).join(".");
}

function aligned(a, b) {
  return Boolean(a && b) && organizationalDomain(a) === organizationalDomain(b);
}

function propDomain(value) {
  const v = String(value || "").replace(/^"|"$/g, "").toLowerCase();
  return v.includes("@") ? v.slice(v.lastIndexOf("@") + 1) : v;
}

function parseHeader(raw) {
  const text = stripComments(
    String(raw).slice(0, MAX_HEADER_CHARS).replace(/^\s*authentication-results\s*:/i, "").replace(/\s+/g, " ")
  );
  const parts = text.split(";").map(p => p.trim());
  const server = (parts.shift() || "").split(" ")[0].toLowerCase();
  if (!server || server.includes("=")) return { server: "", results: [] };

  const results = [];
  for (const part of parts) {
    const m = /^(spf|dkim|dmarc)(?:\s*\/\s*\d+)?\s*=\s*([a-z]+)/i.exec(part);
    if (!m) continue;
    const props = {};
    for (const p of part.matchAll(/\b(smtp|header)\.([a-z]+)\s*=\s*("[^"]*"|\S+)/gi)) {
      props[`${p[1]}.${p[2]}`.toLowerCase()] = p[3];
    }
    const result = m[2].toLowerCase();
    results.push({ method: m[1].toLowerCase(), result: KNOWN.has(result) ? result : "unknown", props });
  }
  return { server, results };
}

/**
 * @param {string|string[]} headers  Authentication-Results header value(s)
 * @param {string} from              the From header
 * @returns {{status: "ok"|"missing"|"malformed"|"untrusted", spf, dkim, dmarc, aligned}}
 */
function analyzeEmailAuth(headers, from) {
  const none = status => ({ status, spf: "missing", dkim: "missing", dmarc: "missing", aligned: null });
  const list = (Array.isArray(headers) ? headers : [headers]).filter(h => typeof h === "string" && h.trim()).slice(0, 10);
  if (!list.length) return none("missing");

  const parsed = list.map(parseHeader);
  if (parsed.every(p => !p.server)) return none("malformed");
  const own = parsed.find(p => p.server === trustedServer());
  if (!own) return none("untrusted");
  if (!own.results.length) return none("malformed");

  const fromDomain = domainOf(extractEmail(from));
  const of = method => own.results.filter(r => r.method === method);
  const spf = of("spf")[0];
  const dkims = of("dkim");
  const dkim = dkims.find(r => r.result === "pass") || dkims[0];
  const dmarc = of("dmarc")[0];

  const passing = [];
  if (spf && spf.result === "pass") passing.push(propDomain(spf.props["smtp.mailfrom"]));
  for (const r of dkims) {
    if (r.result === "pass") passing.push(propDomain(r.props["header.d"] || r.props["header.i"]));
  }
  const known = passing.filter(Boolean);

  return {
    status: "ok",
    spf: spf ? spf.result : "missing",
    dkim: dkim ? dkim.result : "missing",
    dmarc: dmarc ? dmarc.result : "missing",
    // null: nothing passed, or the header does not say for which domain
    aligned: fromDomain && known.length ? known.some(d => aligned(d, fromDomain)) : null
  };
}

/** Missing or unreadable headers and temporary errors add no points: they are not evidence of forgery. */
function authIndicators(auth) {
  if (!auth || auth.status !== "ok" || auth.dmarc === "pass") return [];

  // DMARC already combines SPF, DKIM and alignment, so its failure is counted once
  if (auth.dmarc === "fail") {
    return [{ title: "DMARC failed", details: `The sender address may be forged (SPF: ${auth.spf}, DKIM: ${auth.dkim})`, points: 40 }];
  }

  const out = [];
  if (auth.spf === "fail") out.push({ title: "SPF failed", details: "Sent from a server the domain does not allow", points: 15 });
  if (auth.spf === "softfail") out.push({ title: "SPF soft fail", details: "Sent from a server the domain probably does not allow", points: 8 });
  if (auth.dkim === "fail") out.push({ title: "DKIM failed", details: "The message signature is not valid", points: 10 });
  if (auth.aligned === false) {
    out.push({ title: "Sender not aligned", details: "SPF/DKIM passed for a different domain than the From address", points: 10 });
  }
  return out;
}

module.exports = { analyzeEmailAuth, authIndicators };
