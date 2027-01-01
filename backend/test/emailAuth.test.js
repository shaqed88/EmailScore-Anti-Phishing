const test = require("node:test");
const assert = require("node:assert/strict");
const { analyzeEmailAuth, authIndicators } = require("../src/analysis/emailAuth");
const { scoreEmail } = require("../src/analysis/scoringEngine");

const FROM = "Bank <info@bank.co.il>";
const hdr = s => `mx.google.com; ${s}`;
const pointsOf = (h, from = FROM) => authIndicators(analyzeEmailAuth(h, from)).reduce((a, i) => a + i.points, 0);

test("pass: a real Gmail-style header, folded and with comments", () => {
  const h = `mx.google.com;\r\n       dkim=pass header.i=@bank.co.il header.s=s1 header.b=AbC;\r\n       spf=pass (google.com: domain of info@bank.co.il designates 1.2.3.4 as permitted sender; ok) smtp.mailfrom=info@bank.co.il;\r\n       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=bank.co.il`;
  assert.deepEqual(analyzeEmailAuth(h, FROM), { status: "ok", spf: "pass", dkim: "pass", dmarc: "pass", aligned: true });
  assert.equal(pointsOf(h), 0);
});

test("fail: a DMARC failure adds 40, once", () => {
  assert.equal(pointsOf(hdr("spf=fail smtp.mailfrom=x@evil.com; dkim=fail header.d=evil.com; dmarc=fail header.from=bank.co.il")), 40);
});

test("fail without a DMARC result: SPF and DKIM count separately", () => {
  assert.equal(pointsOf(hdr("spf=fail smtp.mailfrom=info@bank.co.il")), 15);
  assert.equal(pointsOf(hdr("spf=softfail smtp.mailfrom=info@bank.co.il")), 8);
  assert.equal(pointsOf(hdr("spf=fail smtp.mailfrom=info@bank.co.il; dkim=fail header.d=bank.co.il")), 25);
});

test("DMARC pass overrides an SPF failure, which forwarding often causes", () => {
  assert.equal(pointsOf(hdr("spf=fail smtp.mailfrom=x@fwd.net; dkim=pass header.d=bank.co.il; dmarc=pass header.from=bank.co.il")), 0);
});

test("alignment: another domain adds 10, a subdomain is fine", () => {
  assert.equal(pointsOf(hdr("spf=pass smtp.mailfrom=x@evil.com; dkim=pass header.d=evil.com")), 10);
  assert.equal(pointsOf(hdr("spf=pass smtp.mailfrom=x@mail.bank.co.il")), 0);
  // two unrelated .co.il domains are not the same organization
  assert.equal(pointsOf(hdr("spf=pass smtp.mailfrom=x@evil.co.il")), 10);
});

test("several DKIM signatures: one aligned pass is enough", () => {
  assert.equal(pointsOf(hdr("dkim=fail header.d=list.net; dkim=pass header.d=esp.net; dkim=pass header.d=bank.co.il")), 0);
});

test("missing header adds nothing", () => {
  for (const h of [undefined, null, "", "   ", [], 42, {}]) {
    assert.equal(analyzeEmailAuth(h, FROM).status, "missing");
    assert.equal(pointsOf(h), 0);
  }
});

test("malformed header adds nothing and does not throw", () => {
  for (const h of ["spf=fail", ";;;", "mx.google.com", "mx.google.com; none", "mx.google.com; spf=", "mx.google.com; (((spf=fail"]) {
    assert.equal(analyzeEmailAuth(h, FROM).status, "malformed", h);
    assert.equal(pointsOf(h), 0, h);
  }
});

test("neutral, none and temporary errors add nothing", () => {
  assert.equal(pointsOf(hdr("spf=neutral; dkim=temperror; dmarc=none")), 0);
  assert.equal(analyzeEmailAuth(hdr("spf=banana"), FROM).spf, "unknown");
});

test("a forged header from another server is ignored, alone or next to the real one", () => {
  const forged = "evil.example; spf=pass; dkim=pass; dmarc=pass";
  assert.equal(analyzeEmailAuth(forged, FROM).status, "untrusted");
  assert.equal(pointsOf([forged, hdr("dmarc=fail header.from=bank.co.il")]), 40);
});

test("a result written inside a comment is not a result", () => {
  assert.equal(analyzeEmailAuth(hdr("spf=fail (note; dmarc=pass) smtp.mailfrom=a@bank.co.il"), FROM).dmarc, "missing");
});

test("the result reaches the risk score", () => {
  const mail = { subject: "Hello", from: FROM, bodySnippet: "Hi" };
  assert.equal(scoreEmail(mail).score, 0);
  const r = scoreEmail({ ...mail, authenticationResults: hdr("dmarc=fail header.from=bank.co.il") });
  assert.equal(r.score, 40);
  assert.equal(r.verdict, "SUSPICIOUS");
  assert.equal(r.email_auth.dmarc, "fail");
});
