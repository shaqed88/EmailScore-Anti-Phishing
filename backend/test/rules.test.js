// One test per scoring rule: the rule fires with its points, and a similar harmless email does not trigger it
const test = require("node:test");
const assert = require("node:assert/strict");
const { scoreEmail } = require("../src/analysis/scoringEngine");

const points = mail => Object.fromEntries(scoreEmail(mail).indicators.map(i => [i.title, i.points]));
const from = "a@example.com";
const links = n => Array.from({ length: n }, (_, i) => `https://site${i}.com/`);

const RULES = [
  // title, points, triggers, does not trigger
  ["Suspicious subject", 12, { subject: "URGENT: read this" }, { subject: "Weekly digest" }],
  ["Payment-related subject", 10, { subject: "Your refund" }, { subject: "Your photos" }],
  ["Reply-To mismatch", 20, { from, replyTo: "x@other.com" }, { from, replyTo: "b@example.com" }],
  ["Punycode sender domain", 18, { from: "a@xn--pypal-4ve.com" }, { from: "a@paypal.com" }],
  ["Suspicious sender TLD", 10, { from: "a@shop.xyz" }, { from: "a@xyz.com" }],
  ["Suspicious sender domain pattern", 10, { from: "a@secure-login-center.com" }, { from: "a@my-shop.com" }],
  ["Credential harvesting language", 14, { bodySnippet: "Enter your password" }, { bodySnippet: "Enter the building" }],
  ["Urgent language in body", 12, { bodySnippet: "Your account is suspended" }, { bodySnippet: "Your account is ready" }],
  ["Money lure", 12, { bodySnippet: "זכית בהגרלה" }, { bodySnippet: "הזוכים יפורסמו" }],
  ["Fee request", 14, { bodySnippet: "יש לשלם דמי טיפול" }, { bodySnippet: "הטיפול נקבע ליום שני" }],
  ["Request for sensitive details", 20, { bodySnippet: "שלחו צילום תעודת זהות" }, { bodySnippet: "יש להביא תעודת זהות" }],
  ["Short body + multiple links", 12, { bodySnippet: "Look", urls: links(2) }, { bodySnippet: "Look", urls: links(1) }],
  ["Israeli brand impersonation", 25, { from: "בנק הפועלים <a@example.com>" }, { from: "בנק הפועלים <a@bankhapoalim.co.il>" }],
  ["Many link domains", 8, { urls: links(4) }, { urls: links(3) }],
  ["High-risk link pattern", 12, { urls: ["https://bit.ly/abc"] }, { urls: ["https://example.com/about"] }],
  ["Threat intel: malicious URL", 70, { intel: [{ malicious: 1 }] }, { intel: [{ malicious: 0 }] }],
  ["Threat intel: suspicious URL", 35, { intel: [{ suspicious: 1 }] }, { intel: [{ suspicious: 0 }] }],
  ["Has attachments", 5, { attachments: [{ filename: "a.pdf" }] }, { attachments: [] }],
  ["ZIP attachment detected", 18, { hasZip: true }, { hasZip: false }],
  ["Suspicious attachment type", 25, { attachments: [{ filename: "setup.EXE" }] }, { attachments: [{ filename: "exe.pdf" }] }],
  ["Double extension trick", 30, { attachments: [{ filename: "bill.pdf.exe" }] }, { attachments: [{ filename: "v1.2.pdf" }] }],
  ["Click prompt to another domain", 8, { from, bodySnippet: "לחצו כאן", urls: ["https://other.com/"] }, { from, bodySnippet: "לחצו כאן", urls: ["https://example.com/"] }]
];

for (const [title, value, yes, no] of RULES) {
  test(`rule: ${title}`, () => {
    assert.equal(points(yes)[title], value);
    assert.equal(points(no)[title], undefined);
  });
}

test("link mismatch: none aligned 18, some aligned 12, subdomains aligned 0", () => {
  const p = urls => points({ from, urls })["Sender/link domain mismatch"];
  assert.equal(p(["https://other.com/"]), 18);
  assert.equal(p(["https://example.com/", "https://other.com/"]), 12);
  assert.equal(p(["https://www.example.com/"]), undefined);
  assert.equal(p(["https://notexample.com/"]), 18);
});

test("dangerous link schemes: javascript 40, data 25", () => {
  assert.equal(points({ urls: ["JavaScript:alert(1)"] })["Dangerous link scheme"], 40);
  assert.equal(points({ urls: ["data:text/html,x"] })["Dangerous link scheme"], 25);
});

test("a malicious URL is not also counted as suspicious", () => {
  const p = points({ intel: [{ malicious: 1, suspicious: 3 }] });
  assert.equal(p["Threat intel: suspicious URL"], undefined);
});

test("blacklisting a domain blocks every sender on it, and nobody else", () => {
  const BL = require("../src/storage/blacklistStore");
  BL.add("bad.com");
  try {
    assert.equal(scoreEmail({ from: "anyone@bad.com" }).score, 100);
    assert.equal(scoreEmail({ from: "anyone@notbad.com" }).score, 0);
  } finally { BL.remove("bad.com"); }
});

test("repeat sender: 5 for a safe email, 15 for a suspicious one, and the verdict is recomputed", () => {
  const history = [{ sender: from }];
  const t = "Repeat sender detected";
  assert.equal(points({ from, history })[t], 5);
  const mail = { from, replyTo: "x@other.com", subject: "urgent invoice", hasZip: true };
  assert.equal(scoreEmail(mail).verdict, "SUSPICIOUS"); // 60
  const again = scoreEmail({ ...mail, history });
  assert.equal(again.score, 75);
  assert.equal(again.verdict, "MALICIOUS");
  assert.equal(points({ from, history: [{ sender: "else@example.com" }] })[t], undefined);
});

for (const [name, mail] of [
  ["null fields", { subject: null, from: null, bodySnippet: null }],
  ["numbers instead of text", { subject: 5, from: 7, bodySnippet: 9 }],
  ["wrong list types", { urls: "https://a.com", attachments: "x", intel: {}, history: 3 }],
  ["broken list items", { urls: [null, "%%%", 4], attachments: [null, {}, { filename: null }], intel: [null] }],
  ["200,000 characters", { bodySnippet: "דחוף ".repeat(40000) }]
]) {
  test(`hostile input does not throw: ${name}`, () => {
    const r = scoreEmail(mail);
    assert.ok(r.score >= 0 && r.score <= 100);
  });
}
