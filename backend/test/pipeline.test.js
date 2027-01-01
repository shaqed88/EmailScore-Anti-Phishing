const test = require("node:test");
const assert = require("node:assert/strict");
const axios = require("axios");
process.env.LLM_WEIGHT = "0.5";
const { analyzeEmail } = require("../src/analysis/pipeline");

const off = { useIntel: false, useLLM: false };
const PHISH = { subject: "", from: "a@example.com", bodySnippet: "נא להזין קוד סודי ומילות השחזור של הארנק מיד" };

test("Naive Bayes adds its points to the rules and explains them", async () => {
  const r = await analyzeEmail(PHISH, off);
  assert.ok(r.ml.ml_points > 0);
  assert.equal(r.score, r.rule_score + r.ml.ml_points);
  assert.ok(r.indicators.some(i => i.title === "ML phishing language" && i.points === r.ml.ml_points));
});

test("Naive Bayes alone can never flag an email", async () => {
  const r = await analyzeEmail({ ...PHISH, from: "" }, off);
  assert.ok(r.score - r.rule_score <= 20);
  assert.equal(r.verdict, "SAFE");
});

test("an ordinary Hebrew email gets no Naive Bayes points", async () => {
  const r = await analyzeEmail({ subject: "סיכום השיעור", bodySnippet: "היי, מצורף הסיכום. נתראה ביום ראשון." }, off);
  assert.equal(r.score, 0);
  assert.equal(r.verdict, "SAFE");
});

test("useML: false leaves the rule score as it is", async () => {
  const r = await analyzeEmail(PHISH, { ...off, useML: false });
  assert.equal(r.score, r.rule_score);
  assert.equal(r.ml, undefined);
});

for (const field of ["body", "bodySnippet", "text", "plainBody"]) {
  test(`the LLM receives the text from the "${field}" field`, async t => {
    process.env.ANTHROPIC_API_KEY = "k";
    t.after(() => delete process.env.ANTHROPIC_API_KEY);
    const post = t.mock.method(axios, "post", async () => ({ data: { content: [{ type: "text", text: '{"phishing_probability": 50}' }] } }));
    await analyzeEmail({ [field]: "MARKER" }, { useIntel: false });
    assert.match(post.mock.calls[0].arguments[1].messages[0].content, /MARKER/);
  });
}

test("the same email gives the same score every time", async () => {
  const runs = await Promise.all([1, 2, 3].map(() => analyzeEmail(PHISH, off)));
  assert.equal(new Set(runs.map(r => r.score)).size, 1);
});

test("the strongest indicators come first, at most seven", async () => {
  const r = await analyzeEmail({
    subject: "urgent invoice", from: "a@pay-now-secure.xyz", replyTo: "b@c.com", bodySnippet: "verify your password immediately",
    urls: ["http://1.2.3.4/login"], attachments: [{ filename: "a.pdf.exe" }], hasZip: true
  }, off);
  assert.equal(r.top_indicators.length, 7);
  const p = r.indicators.map(i => Math.abs(i.points));
  assert.deepEqual(p, [...p].sort((a, b) => b - a));
});
