const test = require("node:test");
const assert = require("node:assert/strict");
const { scoreEmail } = require("../src/analysis/scoringEngine");
const { verdictOf } = require("../src/analysis/pipeline");
const BL = require("../src/storage/blacklistStore");

const points = r => Object.fromEntries(r.indicators.map(i => [i.title, i.points]));

test("an ordinary email scores 0 and is SAFE", () => {
  const r = scoreEmail({ subject: "Lunch", from: "Dana <dana@example.com>", bodySnippet: "See you at noon" });
  assert.equal(r.score, 0);
  assert.equal(r.verdict, "SAFE");
  assert.deepEqual(r.indicators, []);
});

test("empty or missing input does not throw", () => {
  assert.equal(scoreEmail({}).score, 0);
  assert.equal(scoreEmail(undefined).score, 0);
});

test("the score is the sum of its indicators", () => {
  const r = scoreEmail({
    subject: "Urgent invoice", from: "Billing <a@shop.com>", replyTo: "b@other.com", bodySnippet: "Please pay the attached bill."
  });
  assert.deepEqual(points(r), { "Reply-To mismatch": 20, "Suspicious subject": 12, "Payment-related subject": 10 });
  assert.equal(r.score, 42);
  assert.equal(r.verdict, "SUSPICIOUS");
});

test("the score is capped at 100", () => {
  const r = scoreEmail({
    subject: "Urgent invoice", from: "a@pay-now-secure.xyz", replyTo: "b@other.com", bodySnippet: "verify your password immediately",
    urls: ["javascript:alert(1)", "http://1.2.3.4/login"], attachments: [{ filename: "invoice.pdf.exe" }], hasZip: true
  });
  assert.equal(r.score, 100);
  assert.equal(r.verdict, "MALICIOUS");
});

test("verdict thresholds", () => {
  assert.deepEqual([0, 39, 40, 69, 70, 100].map(verdictOf), ["SAFE", "SAFE", "SUSPICIOUS", "SUSPICIOUS", "MALICIOUS", "MALICIOUS"]);
});

test("a blacklisted sender always scores 100", () => {
  BL.add("bad@example.com");
  try {
    const r = scoreEmail({ from: "Bad <BAD@example.com>", subject: "hi" });
    assert.equal(r.score, 100);
    assert.equal(r.verdict, "MALICIOUS");
  } finally {
    BL.remove("bad@example.com");
  }
});

test("a URL flagged by VirusTotal adds 70", () => {
  const r = scoreEmail({ from: "a@example.com", urls: ["https://example.com/"], intel: [{ malicious: 2 }] });
  assert.equal(points(r)["Threat intel: malicious URL"], 70);
});

test("Hebrew tax-refund phishing is caught by the rules alone", () => {
  const r = scoreEmail({
    subject: "זכאות להחזר מס", from: "רשות המיסים <info@refund-center.info>",
    bodySnippet: "מגיע לך החזר מס. יש לשלוח צילום תעודת זהות ופרטי חשבון בנק."
  });
  const p = points(r);
  assert.equal(p["Money lure"], 12);
  assert.equal(p["Request for sensitive details"], 20);
  assert.equal(p["Israeli brand impersonation"], 25);
  assert.notEqual(r.verdict, "SAFE");
});

test("Hebrew urgency, credentials and a link to another domain", () => {
  const p = points(scoreEmail({
    subject: "דחוף: החשבון נחסם", from: "תמיכה <a@example.com>",
    bodySnippet: "יש לאמת את הסיסמה תוך 24 שעות. לחצו על הקישור", urls: ["https://elsewhere.net/x"]
  }));
  for (const t of ["Suspicious subject", "Credential harvesting language", "Urgent language in body", "Click prompt to another domain"]) {
    assert.ok(p[t] > 0, t);
  }
});

test("Hebrew matching ignores niqqud and direction marks, and matches whole words only", () => {
  assert.ok(points(scoreEmail({ subject: "\u200Fדָּחוּף" }))["Suspicious subject"]);
  assert.equal(scoreEmail({ subject: "חובות הלב", bodySnippet: "הרצאה על הספר" }).score, 0);
});

test("'we will never ask for card details' is not a request for them", () => {
  const p = points(scoreEmail({ bodySnippet: "לעולם לא נבקש ממך לשלוח פרטי כרטיס אשראי במייל." }));
  assert.equal(p["Request for sensitive details"], undefined);
});

test("official Israeli domains are not impersonation, lookalikes are", () => {
  const t = "Israeli brand impersonation";
  assert.equal(points(scoreEmail({ from: "בנק לאומי <a@mail.leumi.co.il>", urls: ["https://www.leumi.co.il/"] }))[t], undefined);
  assert.equal(points(scoreEmail({ from: "ביטוח לאומי <a@btl.gov.il>" }))[t], undefined);
  assert.equal(points(scoreEmail({ from: "Leumi <a@leumi.co.il.example.net>" }))[t], 25);
  assert.equal(points(scoreEmail({ from: "דואר ישראל <a@gmail.com>" }))[t], 25);
});
