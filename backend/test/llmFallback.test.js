const test = require("node:test");
const assert = require("node:assert/strict");
const axios = require("axios");

// Must be set before the pipeline is loaded: LLM_WEIGHT is read once
process.env.LLM_WEIGHT = "0.5";
const { analyzeEmail } = require("../src/analysis/pipeline");

const MAIL = { subject: "Urgent invoice", from: "a@shop.com", replyTo: "b@other.com", bodySnippet: "Please pay the bill." };
const run = (mail = MAIL) => analyzeEmail(mail, { useIntel: false, useML: false });
const answer = text => ({ data: { content: [{ type: "text", text }] } });
const json = p => JSON.stringify({
  phishing_probability: p, label: "phishing", impersonation: { detected: true, claimed_identity: "Shop" }, reasons: ["r"], summary: "s"
});

let calls;
function mockPost(t, fn) {
  calls = 0;
  t.mock.method(axios, "post", async () => fn(++calls));
  t.mock.method(console, "log", () => {});
}

test.beforeEach(() => {
  delete process.env.LLM_PROVIDER;
  delete process.env.OPENROUTER_API_KEY;
  process.env.ANTHROPIC_API_KEY = "test-key";
});

function assertFallback(r) {
  assert.equal(r.llm.available, false);
  assert.equal(r.score, r.rule_score);
  assert.equal(r.score, 42);
  assert.equal(r.verdict, "SUSPICIOUS");
  assert.ok(r.indicators.some(i => i.title === "AI analysis unavailable" && i.points === 0));
}

test("no API key: rules only, and no network call", async t => {
  delete process.env.ANTHROPIC_API_KEY;
  mockPost(t, () => assert.fail("must not call"));
  assertFallback(await run());
  assert.equal(calls, 0);
});

test("network error or timeout: one retry, then rules only", async t => {
  mockPost(t, () => { throw new Error("timeout of 20000ms exceeded"); });
  assertFallback(await run());
  assert.equal(calls, 2);
});

test("HTTP 500 from the provider: rules only", async t => {
  mockPost(t, () => { throw Object.assign(new Error("failed"), { response: { status: 500, data: {} } }); });
  assertFallback(await run());
});

test("an answer that is not JSON, or has no usable number: rules only", async t => {
  mockPost(t, n => answer(n === 1 ? "Sorry, I cannot help" : '{"phishing_probability": "high"}'));
  assertFallback(await run());
});

test("a failed first call recovers on the retry", async t => {
  mockPost(t, n => { if (n === 1) throw new Error("socket hang up"); return answer(json(90)); });
  const r = await run();
  assert.equal(r.llm.available, true);
  assert.equal(r.score, 66); // (42 + 90) / 2
});

test("a probability outside 0-100 is clamped", async t => {
  mockPost(t, () => answer(json(900)));
  assert.equal((await run()).llm.phishing_probability, 100);
});

test("the LLM cannot lower a blacklist match", async t => {
  const BL = require("../src/storage/blacklistStore");
  BL.add("a@shop.com");
  t.after(() => BL.remove("a@shop.com"));
  mockPost(t, () => answer(json(0)));
  assert.equal((await run()).score, 100);
});
