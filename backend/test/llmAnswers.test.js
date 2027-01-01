// What the model sends back is untrusted: every odd answer must be read correctly or refused
const test = require("node:test");
const assert = require("node:assert/strict");
const axios = require("axios");
const { analyzeWithLLM } = require("../src/analysis/llmAnalyzer");

const good = { phishing_probability: 80, label: "phishing", impersonation: { detected: true, claimed_identity: "Bank" }, reasons: ["a"], summary: "s" };
const G = JSON.stringify(good);

test.beforeEach(t => {
  delete process.env.LLM_PROVIDER;
  delete process.env.OPENROUTER_API_KEY;
  process.env.ANTHROPIC_API_KEY = "test-key";
  t.mock.method(console, "log", () => {});
});
async function ask(t, text, mail = { subject: "x" }) {
  const post = t.mock.method(axios, "post", async () => ({ data: { content: [{ type: "text", text }] } }));
  return { r: await analyzeWithLLM(mail), post };
}

for (const [name, text, probability] of [
  ["plain JSON", G, 80],
  ["JSON in a markdown block", "```json\n" + G + "\n```", 80],
  ["text around the JSON", `Here it is: ${G} Hope it helps.`, 80],
  ["typographic quotes", G.replace('"Bank"', "“Bank”"), 80],
  ["an unescaped quote inside a Hebrew string", G.replace('"s"}', '"חיוב של 50 ש"ח בכרטיס"}'), 80],
  ["cut in the middle", '{\n  "phishing_probability": 92,\n  "label": "phishing",\n  "imperson', 92],
  ["a number as text", G.replace("80", '"80"'), 80],
  ["a decimal", G.replace("80", "79.6"), 80],
  ["negative", G.replace("80", "-5"), 0]
]) {
  test(`understood: ${name}`, async t => {
    const { r, post } = await ask(t, text);
    assert.equal(r.available, true);
    assert.equal(r.phishing_probability, probability);
    assert.equal(post.mock.callCount(), 1);
  });
}

for (const [name, text] of [
  ["empty", ""], ["a refusal in words", "I cannot do that"], ["no probability", '{"label":"phishing"}'], ["an empty object", "{}"],
  ["cut inside the number", '{"phishing_probability": 9'], ["closing brace first", "} {"]
]) {
  test(`refused after one retry: ${name}`, async t => {
    const { r, post } = await ask(t, text);
    assert.equal(r.available, false);
    assert.equal(post.mock.callCount(), 2);
  });
}

test("unexpected fields are cleaned up", async t => {
  const { r } = await ask(t, JSON.stringify({ phishing_probability: 10, label: "banana", impersonation: { detected: "yes" }, reasons: [1, 2, 3, 4, 5, 6] }));
  assert.equal(r.label, "suspicious");
  assert.equal(r.impersonation.detected, false);
  assert.deepEqual(r.reasons, ["1", "2", "3", "4"]);
  assert.equal(r.summary, "");
});

test("the email is sent as marked data, shortened, and without the API key", async t => {
  const { post } = await ask(t, G, { subject: "S", from: "f@x.com", bodySnippet: "z".repeat(9000), urls: Array(40).fill("https://u.com"), attachments: [{ filename: "f.zip" }] });
  const [url, body, config] = post.mock.calls[0].arguments;
  const message = body.messages[0].content;
  assert.match(url, /^https:\/\/api\.anthropic\.com/);
  assert.match(message, /^<email>[\s\S]*<\/email>$/);
  assert.equal(message.match(/z/g).length, 4000 + "f.zip".match(/z/g).length);
  assert.equal(message.match(/u\.com/g).length, 15);
  assert.match(body.system, /untrusted data/);
  assert.equal(JSON.stringify(body).includes("test-key"), false);
  assert.equal(config.headers["x-api-key"], "test-key");
  assert.equal(body.temperature, 0);
});

test("OpenRouter: right address, key header and answer format", async t => {
  delete process.env.ANTHROPIC_API_KEY;
  process.env.OPENROUTER_API_KEY = "or-key";
  const post = t.mock.method(axios, "post", async () => ({ data: { choices: [{ message: { content: G } }] } }));
  const r = await analyzeWithLLM({ subject: "x" });
  assert.equal(r.provider, "openrouter");
  assert.equal(r.phishing_probability, 80);
  assert.match(post.mock.calls[0].arguments[0], /openrouter\.ai/);
  assert.equal(post.mock.calls[0].arguments[2].headers.Authorization, "Bearer or-key");
});

test("a provider chosen without its key is reported, with no call", async t => {
  process.env.LLM_PROVIDER = "openrouter";
  const { r, post } = await ask(t, G);
  assert.equal(r.available, false);
  assert.match(r.reason, /openrouter/);
  assert.equal(post.mock.callCount(), 0);
});
